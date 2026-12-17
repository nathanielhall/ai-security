# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Governing: docs/openspec/specs/tech/components/cloud-build/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0009

locals {
  gcp_module_bucket_name       = ""
  gcp_module_job_name          = ""
  gcp_module_runtime_sa_emails = []

  github_server_url_parts = try(
    regex("^(?i:https)://([^/@:\\s?#]+(?::[1-9][0-9]{0,4})?)(.*)$", trimspace(var.github_server_url)),
    null,
  )

  normalized_github_server_url = (
    local.github_server_url_parts != null
    ? trim("https://${lower(local.github_server_url_parts[0])}${local.github_server_url_parts[1]}", "/")
    : "https://github.com"
  )

  github_api_base_url_override_parts = (
    trimspace(var.github_api_base_url) != ""
    ? try(regex("^(?i:https)://([^/@:\\s?#]+(?::[1-9][0-9]{0,4})?)(.*)$", trimspace(var.github_api_base_url)), null)
    : null
  )

  # Derived strictly from variables so provider "github" stays acyclic with module.github.
  effective_github_api_base_url = (
    local.github_api_base_url_override_parts != null
    ? "${trim("https://${lower(local.github_api_base_url_override_parts[0])}${local.github_api_base_url_override_parts[1]}", "/")}/"
    : (local.normalized_github_server_url != "https://github.com" ? "${local.normalized_github_server_url}/api/v3/" : null)
  )

  # Kept separate from var.github_owner so var.github_owner's validation stays acyclic.
  github_host_or_oidc_configured = (
    local.normalized_github_server_url != "https://github.com" ||
    trimspace(var.github_api_base_url) != "" ||
    trimspace(var.github_oidc_issuer_uri) != "" ||
    (var.github_oidc_jwks_json != null && trimspace(var.github_oidc_jwks_json) != "") ||
    length(var.github_oidc_allowed_audiences) > 0
  )

  # Activate GitHub strictly from non-sensitive identity/repository/host inputs so
  # sensitive auth variables never taint local.enabled_hosts for_each keys.
  github_enabled = (
    trimspace(var.github_owner) != "" ||
    length(var.github_repositories) > 0 ||
    var.github_scope_type != "org" ||
    local.github_host_or_oidc_configured
  )

  gitlab_enabled = var.gitlab != null

  gitlab_normalized_url = (
    var.gitlab != null
    ? trim(trimspace(var.gitlab.url), "/")
    : ""
  )

  # Keep module.wif for_each keyed strictly from variable inputs so the Terraform DAG stays acyclic.
  enabled_hosts = toset(concat(
    local.github_enabled ? ["github"] : [],
    local.gitlab_enabled ? ["gitlab"] : [],
  ))

  effective_gcs_transit_bucket_name = (
    var.gcs_transit_bucket_name != ""
    ? var.gcs_transit_bucket_name
    : local.gcp_module_bucket_name
  )

  effective_cloud_run_job_name = (
    var.cloud_run_job_name != ""
    ? var.cloud_run_job_name
    : local.gcp_module_job_name
  )

  effective_cloud_run_runtime_sa_emails = (
    length(var.cloud_run_runtime_sa_emails) > 0
    ? var.cloud_run_runtime_sa_emails
    : local.gcp_module_runtime_sa_emails
  )

  # Defined here (with zero module.gcp references) so root_test.tftest.hcl can assert
  # it without breaking local-mode distribution stripping when gcp.tf is omitted.
  effective_cloudbuild_repo_uri = (
    trimspace(var.cloudbuild_repo_uri) != ""
    ? trimspace(var.cloudbuild_repo_uri)
    : (local.normalized_github_owner != "" ? "${local.normalized_github_server_url}/${local.normalized_github_owner}/ai-security.git" : "")
  )

  # Keep GitHub's configurable WIF IDs for backward compatibility while isolating GitLab
  # onto distinct prefixed IDs so both hosts can share one Terraform state without collisions.
  wif_host_names = {
    github = {
      service_account_id = var.gcp_service_account_id
      wif_pool_id        = var.gcp_wif_pool_id
      wif_provider_id    = var.gcp_wif_provider_id
    }
    # Governing: docs/openspec/specs/tech/components/terraform-gitlab/spec.md#req-0001
    gitlab = {
      service_account_id = "codemender-gitlab-wif-sa"
      wif_pool_id        = "codemender-gitlab-wif-pool"
      wif_provider_id    = "codemender-gitlab-wif-provider"
    }
  }

  # Normalize map and list types across hosts so merge() has uniform object types.
  host_oidc = merge(
    local.github_enabled ? {
      github = {
        oidc_issuer_uri          = module.github[0].oidc_issuer_uri
        oidc_attribute_mapping   = tomap(module.github[0].oidc_attribute_mapping)
        oidc_attribute_condition = module.github[0].oidc_attribute_condition
        oidc_jwks_json           = var.github_oidc_jwks_json
        oidc_allowed_audiences   = tolist(var.github_oidc_allowed_audiences)
        wif_principal_subpaths   = tolist(module.github[0].wif_principal_subpaths)
      }
    } : {},
    local.gitlab_enabled ? {
      gitlab = {
        oidc_issuer_uri          = module.gitlab[0].oidc_issuer_uri
        oidc_attribute_mapping   = tomap(module.gitlab[0].oidc_attribute_mapping)
        oidc_attribute_condition = module.gitlab[0].oidc_attribute_condition
        oidc_jwks_json           = tostring(null)
        oidc_allowed_audiences   = tolist([])
        wif_principal_subpaths   = tolist(module.gitlab[0].wif_principal_subpaths)
      }
    } : {},
  )
}

module "wif" {
  source   = "./modules/wif"
  for_each = local.enabled_hosts

  gcp_project_id              = var.gcp_project_id
  gcp_service_account_id      = local.wif_host_names[each.key].service_account_id
  gcp_wif_pool_id             = local.wif_host_names[each.key].wif_pool_id
  gcp_wif_provider_id         = local.wif_host_names[each.key].wif_provider_id
  execution_mode              = var.execution_mode
  gcs_transit_bucket_name     = local.effective_gcs_transit_bucket_name
  cloud_run_job_name          = local.effective_cloud_run_job_name
  cloud_run_job_location      = var.gcp_region
  cloud_run_runtime_sa_emails = local.effective_cloud_run_runtime_sa_emails
  oidc_issuer_uri             = local.host_oidc[each.key].oidc_issuer_uri
  oidc_attribute_mapping      = local.host_oidc[each.key].oidc_attribute_mapping
  oidc_attribute_condition    = local.host_oidc[each.key].oidc_attribute_condition
  oidc_jwks_json              = local.host_oidc[each.key].oidc_jwks_json
  oidc_allowed_audiences      = local.host_oidc[each.key].oidc_allowed_audiences
  wif_principal_subpaths      = local.host_oidc[each.key].wif_principal_subpaths
}

module "github" {
  source = "./modules/github"
  count  = local.github_enabled ? 1 : 0

  github_server_url              = var.github_server_url
  github_api_base_url            = var.github_api_base_url
  oidc_issuer_uri                = var.github_oidc_issuer_uri
  github_scope_type              = var.github_scope_type
  github_owner                   = var.github_owner
  github_repositories            = var.github_repositories
  github_app_id                  = var.github_app_id
  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  gcp_workload_identity_provider = module.wif["github"].gcp_workload_identity_provider
  gcp_service_account            = module.wif["github"].gcp_service_account
  execution_mode                 = var.execution_mode
  gcs_transit_bucket_name        = local.effective_gcs_transit_bucket_name
  cloud_run_job_name             = local.effective_cloud_run_job_name
}

# Governing: docs/openspec/specs/tech/components/terraform-gitlab/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/terraform-gitlab/spec.md#req-0002
module "gitlab" {
  source = "./modules/gitlab"
  count  = local.gitlab_enabled ? 1 : 0

  gitlab_url                     = var.gitlab.url
  allowed_group_ids              = var.gitlab.allowed_group_ids
  allowed_project_ids            = var.gitlab.allowed_project_ids
  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  gcp_workload_identity_provider = module.wif["gitlab"].gcp_workload_identity_provider
  gcp_service_account            = module.wif["gitlab"].gcp_service_account
  gcs_transit_bucket_name        = local.effective_gcs_transit_bucket_name
  cloud_run_job_name             = local.effective_cloud_run_job_name
}

moved {
  from = module.wif.github_issue_label.codemender_scan
  to   = module.github.github_issue_label.codemender_scan
}

moved {
  from = module.wif.github_actions_secret.wif_provider
  to   = module.github.github_actions_secret.wif_provider
}

moved {
  from = module.wif.github_actions_secret.runner_sa
  to   = module.github.github_actions_secret.runner_sa
}

moved {
  from = module.wif.github_actions_variable.gcp_project_id
  to   = module.github.github_actions_variable.gcp_project_id
}

moved {
  from = module.wif.github_actions_secret.app_id
  to   = module.github.github_actions_secret.app_id
}

moved {
  from = module.wif.github_actions_variable.gcs_transit_bucket
  to   = module.github.github_actions_variable.gcs_transit_bucket
}

moved {
  from = module.wif.github_actions_variable.cloud_run_job_name
  to   = module.github.github_actions_variable.cloud_run_job_name
}

moved {
  from = module.wif.github_actions_variable.gcp_region
  to   = module.github.github_actions_variable.gcp_region
}

# Preserve existing single-host GitHub deployments in place across multi-host keying.
moved {
  from = module.wif
  to   = module.wif["github"]
}

moved {
  from = module.github
  to   = module.github[0]
}
