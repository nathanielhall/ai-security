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

# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0010

module "wif" {
  source = "../../../modules/wif"

  gcp_project_id              = var.gcp_project_id
  gcp_service_account_id      = var.gcp_service_account_id
  gcp_wif_pool_id             = var.gcp_wif_pool_id
  gcp_wif_provider_id         = var.gcp_wif_provider_id
  execution_mode              = var.execution_mode
  gcs_transit_bucket_name     = var.gcs_transit_bucket_name
  cloud_run_job_name          = var.cloud_run_job_name
  cloud_run_job_location      = var.gcp_region
  cloud_run_runtime_sa_emails = var.cloud_run_runtime_sa_emails
  oidc_issuer_uri             = module.github.oidc_issuer_uri
  oidc_attribute_mapping      = module.github.oidc_attribute_mapping
  oidc_attribute_condition    = module.github.oidc_attribute_condition
  oidc_jwks_json              = var.oidc_jwks_json
  oidc_allowed_audiences      = var.oidc_allowed_audiences
  wif_principal_subpaths      = module.github.wif_principal_subpaths
}

module "github" {
  source = "../../../modules/github"

  github_server_url              = var.github_server_url
  github_api_base_url            = var.github_api_base_url
  oidc_issuer_uri                = var.oidc_issuer_uri
  github_scope_type              = var.github_scope_type
  github_owner                   = var.github_owner
  github_repositories            = var.github_repositories
  github_app_id                  = var.github_app_id
  gcp_project_id                 = var.gcp_project_id
  gcp_region                     = var.gcp_region
  gcp_workload_identity_provider = module.wif.gcp_workload_identity_provider
  gcp_service_account            = module.wif.gcp_service_account
  execution_mode                 = var.execution_mode
  gcs_transit_bucket_name        = var.gcs_transit_bucket_name
  cloud_run_job_name             = var.cloud_run_job_name
}
