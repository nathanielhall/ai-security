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

# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0010

output "reports_bucket_name" {
  description = "GCS transit/reports bucket name (pass to vcs-ghes variable gcs_transit_bucket_name)."
  value       = module.gcp.reports_bucket_name
}

output "runner_job_name" {
  description = "Cloud Run v2 Job name (pass to vcs-ghes variable cloud_run_job_name)."
  value       = module.gcp.runner_job_name
}

output "region" {
  description = "GCP region for Core GCP resources (pass to vcs-ghes variable gcp_region)."
  value       = module.gcp.region
}

output "runner_service_account_email" {
  description = "Cloud Run worker Service Account email (wrap in a single-element list for vcs-ghes variable cloud_run_runtime_sa_emails)."
  value       = module.gcp.runner_service_account_email
}

output "artifact_registry_repository" {
  description = "Artifact Registry Docker repository path for runner images."
  value       = module.gcp.artifact_registry_repository
}

output "cloudbuild_service_account_email" {
  description = "Dedicated Cloud Build Service Account email."
  value       = module.gcp.cloudbuild_service_account_email
}

output "next_step_cloud_build_command" {
  description = "Standalone outbound Cloud Build command to manually rebuild, push, and update the Cloud Run Job image."
  value       = module.gcp.next_step_cloud_build_command
}

output "nat_ip" {
  description = "Static IP address allocated for Cloud NAT (null if create_vpc_and_nat is false)."
  value       = module.gcp.nat_ip
}
