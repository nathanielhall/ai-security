# Two-Tier Split Example: Core GCP + GitHub Enterprise Server (GHES)

This blueprint splits CodeMender infrastructure into two independent Terraform
states composing the same child modules used by the
[root Terraform module](../../README.md):

1. **[`core-gcp/`](core-gcp/)** — Provisions shared Google Cloud Run execution
   infrastructure once (`terraform/modules/gcp`) with zero VCS provider
   dependencies or host-specific variables.
2. **[`vcs-ghes/`](vcs-ghes/)** — Provisions a dedicated Workload Identity
   Federation (WIF) pool, OIDC provider (with optional offline JWKS),
   coordinator service account, and optional GitHub repository bootstrap
   (`terraform/modules/wif` + `terraform/modules/github`) for one GHES host,
   consuming the outputs of `core-gcp/` without instantiating `module.gcp`.

Use this layout when separate teams own Google Cloud infrastructure and VCS
federation, or when running private GHES alongside `github.com` (or multiple
GHES instances) against a single shared Cloud Run runner. For single-host
deployments managed in one state, use the root `terraform/` module directly.

## Dedicated WIF Pool Isolation Per Host

**Create one separate Terraform state and one dedicated Workload Identity Pool
per federated host** (for example, keep `github.com` on `codemender-wif-*` and
deploy GHES on `codemender-ghes-wif-*`, or `codemender-ghes-prod-wif-*` and
`codemender-ghes-staging-wif-*` for two GHES instances).

Do **not** attach multiple OIDC providers (such as `github.com` and a private
GHES host) to the same Workload Identity Pool. Google Cloud IAM evaluates
`principalSet://iam.googleapis.com/<pool>/attribute.repository_owner/<owner>`
bindings at the **pool** level rather than the provider level. If two hosts
share a pool and happen to share an organization or repository name, a workflow
running on one host could satisfy the binding and impersonate the coordinator
service account intended for the other.

> **Note:** If you also need storage-level tenant isolation between hosts (so
> short-lived scan snapshots do not share one GCS transit bucket), deploy a
> separate `core-gcp/` stack per host with a distinct `resource_prefix`.

## Step 1: Deploy `core-gcp/`

```bash
cd core-gcp
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars and set project_id (and any optional sizing overrides).
terraform init
terraform plan
terraform apply
terraform output
```

For private GHES deployments, leave `cloudbuild_connection` and
`cloudbuild_repository_id` empty (`""`, the default) so no inbound 2nd-generation
Cloud Build host connection is required. After the Day-0 image bootstrap, deploy
worker container updates outbound using `next_step_cloud_build_command` (or
`make deploy-cloudrun` from `codemender/cicd/`). See the
[Cloud Run user guide](../../../docs/user-guides/cloud-run.md) for runner
operations.

## Step 2: Deploy `vcs-ghes/`

Copy the `core-gcp/` outputs into `vcs-ghes/terraform.tfvars` (or wire them via
`terraform_remote_state` in your own backend configuration):

| `core-gcp` output | `core-gcp` type | `vcs-ghes` variable | `vcs-ghes` type |
| --- | --- | --- | --- |
| `region` | `string` | `gcp_region` | `string` |
| `reports_bucket_name` | `string` | `gcs_transit_bucket_name` | `string` |
| `runner_job_name` | `string` | `cloud_run_job_name` | `string` |
| `runner_service_account_email` | `string` | `cloud_run_runtime_sa_emails` | `list(string)` (wrap in `[...]`) |

> **Important:** `core-gcp` exports `runner_service_account_email` as a single
> `string`, whereas `vcs-ghes` accepts `cloud_run_runtime_sa_emails` as a
> `list(string)`. Wrap the single email in a one-element list:
> `cloud_run_runtime_sa_emails = ["<runner_service_account_email>"]`.

```bash
cd ../vcs-ghes
cp terraform.tfvars.example terraform.tfvars
# Edit terraform.tfvars with your GHES URL, owner/repos, and core-gcp outputs.
terraform init
terraform plan
terraform apply
terraform output -raw next_step_private_key_injection
```

When `github_server_url` is a non-`github.com` host (for example
`https://ghes.example.com`), `vcs-ghes/` automatically derives:

- GitHub provider `base_url`: `https://ghes.example.com/api/v3/`
- WIF OIDC `issuer_uri`: `https://ghes.example.com/_services/token`
- `gh auth login --hostname ghes.example.com` and `GH_HOST=ghes.example.com`
  commands in `next_step_private_key_injection`

### Offline JWKS (Private GHES)

If Google Cloud STS cannot reach your GHES OIDC discovery endpoint over the
public internet, export the public JWKS from GHES, strip any X.509 certificate
fields (`x5c`, `x5t`, `x5t#S256`) rejected by Google Cloud WIF, and pass the
file path (or inline JSON) to `oidc_jwks_json`:

```bash
curl -fsSL https://ghes.example.com/_services/token/.well-known/jwks \
  | jq '{keys: [.keys[] | del(.x5c, .x5t, ."x5t#S256")]}' > ghes-jwks.json
```

`oidc_jwks_json` is intentionally non-sensitive (public verification keys only)
so key diffs remain auditable in `terraform plan`. Preconditions in
`terraform/modules/wif` fail the plan if private/symmetric fields, X.509 fields,
duplicate `kid` values, non-`RSA`/`EC` keys, empty `keys`, or more than 8 keys
are supplied. During signing-key rotation, include both the old and new public
keys in `oidc_jwks_json` (within the 8-key cap), apply Terraform, complete the
rotation, and then remove the retired key.

## Adding Another Host

To federate a second GHES instance against the same `core-gcp/` stack, copy
`vcs-ghes/` into a separate directory with its own backend/state and override
`gcp_wif_pool_id`, `gcp_wif_provider_id`, and `gcp_service_account_id` with
unique identifiers for that host.
