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

# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0001
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0002
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0006
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0009
# Hermetic unit tests for GitHub OIDC scoping and repository bootstrap module

mock_provider "github" {}

variables {
  github_owner                   = "test-org"
  github_app_id                  = "123456"
  github_repositories            = ["repo-a", "test-org/repo-b"]
  gcp_project_id                 = "test-codemender-project"
  gcp_region                     = "global"
  execution_mode                 = "local"
  gcp_workload_identity_provider = "projects/123456789/locations/global/workloadIdentityPools/codemender-wif-pool/providers/codemender-wif-provider"
  gcp_service_account            = "codemender-wif-sa@test-codemender-project.iam.gserviceaccount.com"
}

run "local_mode_github_resources_and_oidc_outputs" {
  command = plan

  assert {
    condition     = output.github_api_base_url == null
    error_message = "Expected github_api_base_url to be null by default on github.com."
  }

  assert {
    condition     = output.oidc_issuer_uri == "https://token.actions.githubusercontent.com"
    error_message = "Expected oidc_issuer_uri to match GitHub Actions OIDC issuer."
  }

  assert {
    condition     = !strcontains(output.next_step_private_key_injection, "--hostname") && !strcontains(output.next_step_private_key_injection, "GH_HOST")
    error_message = "Expected next_step_private_key_injection to omit GHES host guidance on github.com."
  }

  assert {
    condition     = output.oidc_attribute_condition == "assertion.repository_owner == 'test-org'"
    error_message = "Expected oidc_attribute_condition to match org scoping."
  }

  assert {
    condition     = output.wif_principal_subpaths == tolist(["attribute.repository_owner/test-org"])
    error_message = "Expected wif_principal_subpaths to contain org repository_owner subpath."
  }

  assert {
    condition     = length(github_issue_label.codemender_scan) == 2
    error_message = "Label 'codemender-scan' must be created for both target repositories."
  }

  assert {
    condition     = length(github_actions_secret.wif_provider) == 2 && github_actions_secret.wif_provider["repo-a"].secret_name == "CODEMENDER_WORKLOAD_IDENTITY_PROVIDER"
    error_message = "CODEMENDER_WORKLOAD_IDENTITY_PROVIDER secret must be created for both target repositories."
  }

  assert {
    condition     = length(github_actions_secret.runner_sa) == 2 && github_actions_secret.runner_sa["repo-a"].secret_name == "CODEMENDER_SERVICE_ACCOUNT"
    error_message = "CODEMENDER_SERVICE_ACCOUNT secret must be created for both target repositories."
  }

  assert {
    condition     = length(github_actions_variable.gcp_project_id) == 2 && github_actions_variable.gcp_project_id["repo-a"].variable_name == "CODEMENDER_GCP_PROJECT_ID"
    error_message = "CODEMENDER_GCP_PROJECT_ID variable must be created for both target repositories."
  }

  assert {
    condition     = length(github_actions_secret.app_id) == 2
    error_message = "GH_APP_ID secret must be created for both target repositories."
  }

  assert {
    condition     = length(github_actions_variable.gcs_transit_bucket) == 0 && length(github_actions_variable.cloud_run_job_name) == 0 && length(github_actions_variable.gcp_region) == 0
    error_message = "Cloud Run GitHub repository variables must not be created in local mode."
  }
}

run "cloud_run_execution_mode_github_variables" {
  command = plan

  variables {
    execution_mode          = "cloud_run"
    gcp_region              = "us-central1"
    gcs_transit_bucket_name = "cm-transit-bucket"
    cloud_run_job_name      = "codemender-runner"
  }

  assert {
    condition     = length(github_actions_variable.gcs_transit_bucket) == 2 && github_actions_variable.gcs_transit_bucket["repo-a"].variable_name == "CODEMENDER_GCS_TRANSIT_BUCKET" && github_actions_variable.gcs_transit_bucket["repo-a"].value == "cm-transit-bucket"
    error_message = "CODEMENDER_GCS_TRANSIT_BUCKET repository variable must be configured on both target repositories."
  }

  assert {
    condition     = length(github_actions_variable.cloud_run_job_name) == 2 && github_actions_variable.cloud_run_job_name["repo-a"].variable_name == "CODEMENDER_CLOUD_RUN_JOB_NAME" && github_actions_variable.cloud_run_job_name["repo-a"].value == "codemender-runner"
    error_message = "CODEMENDER_CLOUD_RUN_JOB_NAME repository variable must be configured on both target repositories."
  }

  assert {
    condition     = length(github_actions_variable.gcp_region) == 2 && github_actions_variable.gcp_region["repo-a"].variable_name == "CODEMENDER_GCP_REGION" && github_actions_variable.gcp_region["repo-a"].value == "us-central1"
    error_message = "CODEMENDER_GCP_REGION repository variable must be configured on both target repositories."
  }
}

run "repository_list_scoping_and_normalization" {
  command = plan

  variables {
    github_scope_type = "repositories"
    github_repositories = [
      "repo-a",
      "test-org/repo-b",
      "https://github.com/test-org/repo-c",
      "http://github.com/test-org/repo-d.git",
      "https://github.com/test-org/repo-e/",
    ]
  }

  assert {
    condition     = output.oidc_attribute_condition == "assertion.repository in [\"test-org/repo-a\",\"test-org/repo-b\",\"test-org/repo-c\",\"test-org/repo-d\",\"test-org/repo-e\"]"
    error_message = "oidc_attribute_condition does not match expected repository list scoping."
  }

  assert {
    condition     = length(output.wif_principal_subpaths) == 5 && contains(output.wif_principal_subpaths, "attribute.repository/test-org/repo-a") && contains(output.wif_principal_subpaths, "attribute.repository/test-org/repo-e")
    error_message = "wif_principal_subpaths must contain each normalized full repository name."
  }

  assert {
    condition     = length(github_issue_label.codemender_scan) == 5 && contains(keys(github_issue_label.codemender_scan), "repo-a") && contains(keys(github_issue_label.codemender_scan), "repo-b") && contains(keys(github_issue_label.codemender_scan), "repo-c") && contains(keys(github_issue_label.codemender_scan), "repo-d") && contains(keys(github_issue_label.codemender_scan), "repo-e")
    error_message = "Labels must be created based on short_repo_names."
  }
}

run "repositories_scope_requires_non_empty_github_repositories" {
  command = plan

  variables {
    github_scope_type   = "repositories"
    github_repositories = []
  }

  expect_failures = [
    var.github_repositories,
  ]
}

run "cloud_run_mode_requires_gcs_transit_bucket_name" {
  command = plan

  variables {
    execution_mode          = "cloud_run"
    gcs_transit_bucket_name = ""
  }

  expect_failures = [
    var.gcs_transit_bucket_name,
  ]
}

run "empty_github_owner_rejected_in_org_scope" {
  command = plan

  variables {
    github_scope_type = "org"
    github_owner      = "   "
  }

  expect_failures = [
    var.github_owner,
  ]
}

run "normalized_github_com_url_preserves_defaults" {
  command = plan

  variables {
    github_server_url = "  HTTPS://GITHUB.COM///  "
  }

  assert {
    condition     = output.github_api_base_url == null
    error_message = "Expected normalized github.com server URL to keep github_api_base_url null."
  }

  assert {
    condition     = output.oidc_issuer_uri == "https://token.actions.githubusercontent.com"
    error_message = "Expected normalized github.com server URL to keep default oidc_issuer_uri."
  }

  assert {
    condition     = !strcontains(output.next_step_private_key_injection, "--hostname")
    error_message = "Expected normalized github.com server URL to keep github.com CLI guidance."
  }
}

run "ghes_derivation_and_arbitrary_host_stripping" {
  command = plan

  variables {
    github_server_url = "  https://GHES.example.com/  "
    github_owner      = "HTTPS://GHES.example.com/acme-org/"
    github_scope_type = "repositories"
    github_repositories = [
      "repo-a",
      "https://ghes.example.com:8443/acme-org/repo-b.git",
      "http://ghes.example.com/acme-org/repo-c///",
    ]
  }

  assert {
    condition     = output.github_api_base_url == "https://ghes.example.com/api/v3/"
    error_message = "Expected github_api_base_url to derive 'https://ghes.example.com/api/v3/'."
  }

  assert {
    condition     = output.oidc_issuer_uri == "https://ghes.example.com/_services/token"
    error_message = "Expected oidc_issuer_uri to derive 'https://ghes.example.com/_services/token'."
  }

  assert {
    condition     = tolist(output.full_repo_names) == tolist(["acme-org/repo-a", "acme-org/repo-b", "acme-org/repo-c"])
    error_message = "Expected full_repo_names to strip arbitrary-host prefixes, ports, trailing slashes, and .git suffixes."
  }

  assert {
    condition     = output.short_repo_names == toset(["repo-a", "repo-b", "repo-c"])
    error_message = "Expected short_repo_names to contain unique short repo names."
  }

  assert {
    condition     = strcontains(output.next_step_private_key_injection, "--hostname ghes.example.com") && strcontains(output.next_step_private_key_injection, "GH_HOST=ghes.example.com")
    error_message = "Expected next_step_private_key_injection to include --hostname and GH_HOST guidance for ghes.example.com."
  }
}

run "ghes_port_stripped_from_gh_cli_hostname" {
  command = plan

  variables {
    github_server_url = "https://GHES.example.com:8443/"
  }

  assert {
    condition     = output.github_api_base_url == "https://ghes.example.com:8443/api/v3/"
    error_message = "Expected port to be preserved in derived github_api_base_url."
  }

  assert {
    condition     = output.oidc_issuer_uri == "https://ghes.example.com:8443/_services/token"
    error_message = "Expected port to be preserved in derived oidc_issuer_uri."
  }

  assert {
    condition     = strcontains(output.next_step_private_key_injection, "--hostname ghes.example.com") && !strcontains(output.next_step_private_key_injection, "--hostname ghes.example.com:8443") && strcontains(output.next_step_private_key_injection, "GH_HOST=ghes.example.com")
    error_message = "Expected port to be stripped from --hostname and GH_HOST guidance."
  }
}

run "ghes_explicit_overrides_and_path_case_preserved" {
  command = plan

  variables {
    github_server_url   = "https://ghes.example.com"
    github_api_base_url = "HTTPS://API.example.com/CustomPath/v3"
    oidc_issuer_uri     = "HTTPS://IDP.example.com/CustomIssuer/"
  }

  assert {
    condition     = output.github_api_base_url == "https://api.example.com/CustomPath/v3/"
    error_message = "Expected github_api_base_url override to lowercase scheme/host, preserve path case, and append a trailing slash."
  }

  assert {
    condition     = output.oidc_issuer_uri == "https://idp.example.com/CustomIssuer"
    error_message = "Expected oidc_issuer_uri override to lowercase scheme/host, preserve path case, and strip trailing slashes."
  }
}

run "github_com_explicit_overrides_applied" {
  command = plan

  variables {
    github_api_base_url = "https://proxy.example.com/api/v3/"
    oidc_issuer_uri     = "https://oidc.example.com/tokens"
  }

  assert {
    condition     = output.github_api_base_url == "https://proxy.example.com/api/v3/"
    error_message = "Expected explicit github_api_base_url override to apply on github.com."
  }

  assert {
    condition     = output.oidc_issuer_uri == "https://oidc.example.com/tokens"
    error_message = "Expected explicit oidc_issuer_uri override to apply on github.com."
  }
}

run "bare_url_owner_without_trailing_slash_rejected" {
  command = plan

  variables {
    github_scope_type = "org"
    github_owner      = "https://ghes.example.com"
  }

  expect_failures = [
    var.github_owner,
  ]
}

run "bare_url_owner_with_trailing_slash_rejected" {
  command = plan

  variables {
    github_scope_type = "org"
    github_owner      = "https://ghes.example.com/"
  }

  expect_failures = [
    var.github_owner,
  ]
}

run "ownerless_arbitrary_host_repo_url_rejected_without_owner" {
  command = plan

  variables {
    github_scope_type   = "repositories"
    github_owner        = ""
    github_repositories = ["https://ghes.example.com/repo-only"]
  }

  expect_failures = [
    var.github_owner,
  ]
}

run "bare_repo_url_without_trailing_slash_rejected_without_owner" {
  command = plan

  variables {
    github_scope_type   = "repositories"
    github_owner        = ""
    github_repositories = ["https://ghes.example.com"]
  }

  expect_failures = [
    var.github_owner,
  ]
}

run "reject_http_github_server_url" {
  command = plan

  variables {
    github_server_url = "http://ghes.example.com"
  }

  expect_failures = [
    var.github_server_url,
  ]
}

run "reject_non_http_scheme_github_server_url" {
  command = plan

  variables {
    github_server_url = "ftp://ghes.example.com"
  }

  expect_failures = [
    var.github_server_url,
  ]
}

run "reject_missing_hostname_github_server_url" {
  command = plan

  variables {
    github_server_url = "https://"
  }

  expect_failures = [
    var.github_server_url,
  ]
}

run "reject_port_only_github_server_url" {
  command = plan

  variables {
    github_server_url = "https://:8443"
  }

  expect_failures = [
    var.github_server_url,
  ]
}

run "reject_userinfo_github_server_url" {
  command = plan

  variables {
    github_server_url = "https://user@ghes.example.com"
  }

  expect_failures = [
    var.github_server_url,
  ]
}

run "reject_query_string_github_server_url" {
  command = plan

  variables {
    github_server_url = "https://ghes.example.com?foo=bar"
  }

  expect_failures = [
    var.github_server_url,
  ]
}

run "reject_fragment_github_server_url" {
  command = plan

  variables {
    github_server_url = "https://ghes.example.com#frag"
  }

  expect_failures = [
    var.github_server_url,
  ]
}

run "reject_whitespace_github_server_url" {
  command = plan

  variables {
    github_server_url = "https://ghes example.com"
  }

  expect_failures = [
    var.github_server_url,
  ]
}

run "reject_invalid_github_api_base_url" {
  command = plan

  variables {
    github_api_base_url = "http://ghes.example.com/api/v3/"
  }

  expect_failures = [
    var.github_api_base_url,
  ]
}

run "reject_invalid_oidc_issuer_uri" {
  command = plan

  variables {
    oidc_issuer_uri = "https://ghes.example.com/_services/token?x=1"
  }

  expect_failures = [
    var.oidc_issuer_uri,
  ]
}

