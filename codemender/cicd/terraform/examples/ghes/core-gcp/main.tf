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

module "gcp" {
  source = "../../../modules/gcp"

  project_id                      = var.project_id
  region                          = var.region
  resource_prefix                 = var.resource_prefix
  reports_bucket_name             = var.reports_bucket_name
  reports_bucket_ttl_days         = var.reports_bucket_ttl_days
  runner_cpu                      = var.runner_cpu
  runner_memory                   = var.runner_memory
  runner_timeout                  = var.runner_timeout
  create_vpc_and_nat              = var.create_vpc_and_nat
  existing_vpc_connector_id       = var.existing_vpc_connector_id
  vpc_connector_cidr              = var.vpc_connector_cidr
  vpc_connector_min_instances     = var.vpc_connector_min_instances
  vpc_connector_max_instances     = var.vpc_connector_max_instances
  vpc_connector_machine_type      = var.vpc_connector_machine_type
  auto_build_image                = var.auto_build_image
  cloudbuild_connection           = var.cloudbuild_connection
  cloudbuild_repo_uri             = var.cloudbuild_repo_uri
  cloudbuild_repository_name      = var.cloudbuild_repository_name
  cloudbuild_repository_id        = var.cloudbuild_repository_id
  cloudbuild_trigger_branch_regex = var.cloudbuild_trigger_branch_regex
}
