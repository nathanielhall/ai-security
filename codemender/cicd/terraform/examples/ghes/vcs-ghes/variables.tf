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

# --- GCP Project & Dedicated GHES WIF Identifiers ---

variable "gcp_project_id" {
  type        = string
  description = "The GCP Project ID hosting the dedicated GHES Workload Identity Pool and coordinator Service Account."
}

variable "gcp_wif_pool_id" {
  type        = string
  default     = "codemender-ghes-wif-pool"
  description = "Dedicated Workload Identity Pool ID for this GHES host. Must be distinct from other federated hosts (for example, github.com's 'codemender-wif-pool') because GCP IAM evaluates principalSet:// bindings at the pool level."
}

variable "gcp_wif_provider_id" {
  type        = string
  default     = "codemender-ghes-wif-provider"
  description = "Dedicated Workload Identity Pool Provider ID for this GHES host."
}

variable "gcp_service_account_id" {
  type        = string
  default     = "codemender-ghes-wif-sa"
  description = "Dedicated coordinator Service Account ID for this GHES host."
}

# --- Execution Mode & Core GCP Stack Outputs ---

variable "execution_mode" {
  type        = string
  default     = "cloud_run"
  description = "Execution mode: 'cloud_run' (recommended; consumes outputs from ../core-gcp) or 'local'."

  validation {
    condition     = contains(["local", "cloud_run"], var.execution_mode)
    error_message = "execution_mode must be either 'local' or 'cloud_run'."
  }
}

variable "gcp_region" {
  type        = string
  default     = "us-central1"
  description = "GCP region matching the 'region' output of ../core-gcp."

  validation {
    condition     = var.execution_mode != "cloud_run" || (length(trimspace(var.gcp_region)) > 0 && lower(trimspace(var.gcp_region)) != "global")
    error_message = "gcp_region must be a regional Google Cloud location (for example, 'us-central1') when execution_mode is 'cloud_run'."
  }
}

variable "gcs_transit_bucket_name" {
  type        = string
  default     = ""
  description = "GCS transit bucket name from the 'reports_bucket_name' output of ../core-gcp. Required when execution_mode is 'cloud_run'."
}

variable "cloud_run_job_name" {
  type        = string
  default     = ""
  description = "Cloud Run v2 Job name from the 'runner_job_name' output of ../core-gcp. Required when execution_mode is 'cloud_run'."
}

variable "cloud_run_runtime_sa_emails" {
  type        = list(string)
  default     = []
  description = "List of Cloud Run worker Service Account emails authorized for actAs. Wrap the single-string 'runner_service_account_email' output of ../core-gcp in a one-element list (for example, [\"codemender-runner-sa@<project>.iam.gserviceaccount.com\"])."
}

# --- Offline JWKS & Allowed Audiences ---

variable "oidc_jwks_json" {
  type        = string
  default     = null
  sensitive   = false
  description = "Optional JWKS document containing public OIDC verification keys (inline JSON text or readable file path; '~' is expanded). Omit (null) when Google Cloud STS can reach GHES OIDC discovery."
}

variable "oidc_allowed_audiences" {
  type        = list(string)
  default     = []
  nullable    = false
  description = "Optional list of acceptable 'aud' claim values for OIDC tokens. Leave empty to retain Google Cloud's default STS audience."

  validation {
    condition     = alltrue([for a in var.oidc_allowed_audiences : a != null && length(trimspace(a)) > 0])
    error_message = "Each entry in oidc_allowed_audiences must be a non-empty, non-whitespace string."
  }
}

# --- GHES Host, Scoping & Provider Authentication ---

variable "github_server_url" {
  type        = string
  nullable    = false
  description = "Required HTTPS base URL of the target GHES host (for example, 'https://ghes.example.com')."

  validation {
    condition     = can(regex("^(?i:https)://[^/@:\\s?#]+(:[1-9][0-9]{0,4})?(/[^@\\s?#]*)?$", trimspace(var.github_server_url)))
    error_message = "github_server_url must be a valid HTTPS URL without userinfo ('@'), query strings ('?'), fragments ('#'), or embedded whitespace."
  }
}

variable "github_api_base_url" {
  type        = string
  default     = ""
  nullable    = false
  description = "Optional HTTPS override for the GitHub REST API base URL. Defaults to '<normalized_github_server_url>/api/v3/' on GHES."

  validation {
    condition     = trimspace(var.github_api_base_url) == "" || can(regex("^(?i:https)://[^/@:\\s?#]+(:[1-9][0-9]{0,4})?(/[^@\\s?#]*)?$", trimspace(var.github_api_base_url)))
    error_message = "github_api_base_url must be empty or a valid HTTPS URL without userinfo ('@'), query strings ('?'), fragments ('#'), or embedded whitespace."
  }
}

variable "oidc_issuer_uri" {
  type        = string
  default     = ""
  nullable    = false
  description = "Optional HTTPS override for the GitHub Actions OIDC issuer URI. Defaults to '<normalized_github_server_url>/_services/token' on GHES."

  validation {
    condition     = trimspace(var.oidc_issuer_uri) == "" || can(regex("^(?i:https)://[^/@:\\s?#]+(:[1-9][0-9]{0,4})?(/[^@\\s?#]*)?$", trimspace(var.oidc_issuer_uri)))
    error_message = "oidc_issuer_uri must be empty or a valid HTTPS URL without userinfo ('@'), query strings ('?'), fragments ('#'), or embedded whitespace."
  }
}

variable "github_scope_type" {
  type        = string
  default     = "org"
  description = "Scoping type for WIF authentication: 'org', 'user', or 'repositories'."
}

variable "github_owner" {
  type        = string
  default     = ""
  description = "GHES organization name or username (or full URL). Required when github_scope_type is 'org' or 'user', or when github_repositories contains short names."
}

variable "github_repositories" {
  type        = list(string)
  default     = []
  description = "Target GHES repositories in 'repo', 'owner/repo', or 'https://<host>/owner/repo(.git)' format."
}

variable "github_app_id" {
  type        = string
  default     = ""
  description = "Optional numeric GitHub App ID for provider app_auth and GH_APP_ID secret bootstrap."
}

variable "github_app_installation_id" {
  type        = string
  default     = ""
  description = "Optional GitHub App Installation ID for provider app_auth."
}

variable "github_app_pem_file" {
  type        = string
  default     = ""
  sensitive   = true
  description = "Optional path to GitHub App private key PEM file or inline PEM text for provider app_auth."
}

variable "github_mgmt_token" {
  type        = string
  default     = null
  sensitive   = true
  description = "Optional personal access token for GHES provider authentication when not using GitHub App or ambient auth."
}
