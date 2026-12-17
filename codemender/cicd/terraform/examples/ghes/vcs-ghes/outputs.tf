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

# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0010

output "gcp_workload_identity_provider" {
  description = "Full resource name of the GHES Workload Identity Provider."
  value       = module.wif.gcp_workload_identity_provider
}

output "gcp_service_account" {
  description = "Dedicated GHES coordinator Service Account email."
  value       = module.wif.gcp_service_account
}

output "github_api_base_url" {
  description = "Derived GitHub REST API base URL for the GHES host."
  value       = module.github.github_api_base_url
}

output "oidc_issuer_uri" {
  description = "Derived or overridden OIDC issuer URI for the GHES host."
  value       = module.github.oidc_issuer_uri
}

output "next_step_private_key_injection" {
  description = "Commands to authenticate gh CLI to GHES and inject GH_APP_PRIVATE_KEY without storing it in Terraform state."
  value       = module.github.next_step_private_key_injection
}
