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

variable "project_id" {
  type        = string
  description = "The GCP Project ID where shared Core GCP runner resources will be deployed."
}

variable "region" {
  type        = string
  default     = "us-central1"
  description = "Regional Google Cloud location for Core GCP resources (for example, 'us-central1')."

  validation {
    condition     = length(trimspace(var.region)) > 0 && lower(trimspace(var.region)) != "global"
    error_message = "region must be a regional Google Cloud location (for example, 'us-central1'); 'global' and empty values are not valid."
  }
}

variable "resource_prefix" {
  type        = string
  default     = "codemender"
  description = "Prefix used for naming provisioned GCP resources to prevent multi-deployment collisions."
}

variable "reports_bucket_name" {
  type        = string
  default     = ""
  description = "Optional custom name for the GCS reports and transit bucket."
}

variable "reports_bucket_ttl_days" {
  type        = number
  default     = 7
  description = "Number of days to retain objects in the GCS reports and transit bucket before lifecycle deletion."

  validation {
    condition     = var.reports_bucket_ttl_days >= 1 && floor(var.reports_bucket_ttl_days) == var.reports_bucket_ttl_days
    error_message = "reports_bucket_ttl_days must be a whole number greater than or equal to 1."
  }
}

variable "runner_cpu" {
  type        = string
  default     = "2"
  description = "CPU limit for Cloud Run Job worker tasks (e.g. '1', '2', '4', '8')."
}

variable "runner_memory" {
  type        = string
  default     = "8Gi"
  description = "Memory limit for Cloud Run Job worker tasks (e.g. '2Gi', '4Gi', '8Gi')."
}

variable "runner_timeout" {
  type        = string
  default     = "3600s"
  description = "Task timeout for Cloud Run Job worker tasks (e.g. '600s', '1800s', '3600s')."
}

variable "create_vpc_and_nat" {
  type        = bool
  default     = false
  description = "Whether to create a dedicated VPC network, subnet, connector, and Cloud NAT for private egress."
}

variable "existing_vpc_connector_id" {
  type        = string
  default     = null
  description = "ID of an existing Serverless VPC Access Connector if create_vpc_and_nat is false."
}

variable "vpc_connector_cidr" {
  type        = string
  default     = "10.0.0.0/26"
  description = "CIDR range (/28 or /26) for the Serverless VPC Access Connector."
}

variable "vpc_connector_min_instances" {
  type        = number
  default     = 2
  description = "Minimum number of instances for the Serverless VPC Access Connector."
}

variable "vpc_connector_max_instances" {
  type        = number
  default     = 3
  description = "Maximum number of instances for the Serverless VPC Access Connector."
}

variable "vpc_connector_machine_type" {
  type        = string
  default     = "e2-micro"
  description = "Machine type for the Serverless VPC Access Connector."
}

variable "auto_build_image" {
  type        = bool
  default     = true
  description = "Whether Terraform should perform a one-time Day-0 Cloud Build (cloudbuild.yaml) to push :initial and :latest when :latest does not yet exist in Artifact Registry."
}

variable "cloudbuild_connection" {
  type        = string
  default     = ""
  description = "Optional Cloud Build 2nd-generation host connection name or full resource ID. Leave empty ('') for outbound-only private deployments."
}

variable "cloudbuild_repo_uri" {
  type        = string
  default     = ""
  description = "Optional HTTPS Git clone URI linked to Cloud Build when cloudbuild_connection is set."
}

variable "cloudbuild_repository_name" {
  type        = string
  default     = ""
  description = "Optional custom name for the google_cloudbuildv2_repository resource created under cloudbuild_connection."
}

variable "cloudbuild_repository_id" {
  type        = string
  default     = ""
  description = "Optional full resource ID of a pre-linked Cloud Build 2nd-generation repository. Mutually exclusive with cloudbuild_connection."
}

variable "cloudbuild_trigger_branch_regex" {
  type        = string
  default     = "^main$"
  description = "Regular expression matching branch push events that trigger Cloud Build container rebuilds."
}
