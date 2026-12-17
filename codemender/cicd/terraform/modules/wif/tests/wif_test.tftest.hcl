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
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0003
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0005
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/terraform/spec.md#req-0008
# Hermetic unit tests for repo-host-agnostic GCP Workload Identity Federation (WIF) module
mock_provider "google" {}

variables {
  gcp_project_id  = "test-codemender-project"
  execution_mode  = "local"
  oidc_issuer_uri = "https://token.actions.githubusercontent.com"
  oidc_attribute_mapping = {
    "google.subject"             = "assertion.sub"
    "attribute.actor"            = "assertion.actor"
    "attribute.repository"       = "assertion.repository"
    "attribute.repository_owner" = "assertion.repository_owner"
  }
  oidc_attribute_condition = "assertion.repository_owner == 'test-org'"
  wif_principal_subpaths   = ["attribute.repository_owner/test-org"]
}

run "local_mode_wif_resources" {
  command = plan

  assert {
    condition     = output.execution_mode == "local"
    error_message = "Expected execution_mode output to be 'local'."
  }

  assert {
    condition     = google_service_account.runner_sa.account_id == "codemender-wif-sa"
    error_message = "Runner Service Account ID does not match expected default 'codemender-wif-sa'."
  }

  assert {
    condition     = google_iam_workload_identity_pool.wif_pool.workload_identity_pool_id == "codemender-wif-pool"
    error_message = "Workload Identity Pool ID does not match expected default 'codemender-wif-pool'."
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.workload_identity_pool_provider_id == "codemender-wif-provider"
    error_message = "Workload Identity Provider ID does not match expected default 'codemender-wif-provider'."
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.attribute_condition == "assertion.repository_owner == 'test-org'"
    error_message = "Provider attribute condition does not match expected input."
  }

  assert {
    condition     = contains(keys(google_project_service.enabled_apis), "sts.googleapis.com")
    error_message = "Local execution mode must enable sts.googleapis.com."
  }

  assert {
    condition     = contains(keys(google_project_service.enabled_apis), "aiplatform.googleapis.com")
    error_message = "Local execution mode must enable aiplatform.googleapis.com."
  }

  assert {
    condition     = !contains(keys(google_project_service.enabled_apis), "run.googleapis.com") && !contains(keys(google_project_service.enabled_apis), "storage.googleapis.com")
    error_message = "Local execution mode must not enable run.googleapis.com or storage.googleapis.com."
  }

  assert {
    condition     = length(google_project_iam_member.vertex_ai_user) == 1 && google_project_iam_member.vertex_ai_user[0].role == "roles/aiplatform.user"
    error_message = "Runner Service Account must be granted Vertex AI User role in local mode."
  }

  assert {
    condition     = length(google_service_account_iam_member.wif_principal_binding) == 1 && contains(keys(google_service_account_iam_member.wif_principal_binding), "attribute.repository_owner/test-org")
    error_message = "WIF principal binding must be created for the configured subpath."
  }

  assert {
    condition     = length(google_cloud_run_v2_job_iam_member.cloud_run_job_executor) == 0
    error_message = "Cloud Run job executor role binding must not be created in local mode."
  }

  assert {
    condition     = length(google_project_iam_member.cloud_run_viewer) == 0
    error_message = "Project-level Cloud Run viewer role binding must not be created in local mode."
  }

  assert {
    condition     = length(google_storage_bucket_iam_member.transit_bucket_access) == 0
    error_message = "Transit bucket IAM binding must not be created in local mode."
  }

  assert {
    condition     = length(google_service_account_iam_member.cloud_run_runtime_sa_act_as) == 0
    error_message = "Cloud Run runtime SA actAs bindings must not be created in local mode."
  }
}

run "cloud_run_execution_mode_iam" {
  command = plan

  override_resource {
    target          = google_service_account.runner_sa
    override_during = plan
    values = {
      name  = "projects/test-codemender-project/serviceAccounts/codemender-wif-sa@test-codemender-project.iam.gserviceaccount.com"
      email = "codemender-wif-sa@test-codemender-project.iam.gserviceaccount.com"
    }
  }

  variables {
    execution_mode              = "cloud_run"
    gcs_transit_bucket_name     = "cm-transit-bucket"
    cloud_run_job_name          = "codemender-runner"
    cloud_run_job_location      = "us-central1"
    cloud_run_runtime_sa_emails = ["codemender-runner-sa@test-codemender-project.iam.gserviceaccount.com"]
  }

  assert {
    condition     = output.execution_mode == "cloud_run"
    error_message = "execution_mode output must reflect 'cloud_run'."
  }

  assert {
    condition     = contains(keys(google_project_service.enabled_apis), "sts.googleapis.com")
    error_message = "Cloud Run execution mode must enable sts.googleapis.com."
  }

  assert {
    condition     = contains(keys(google_project_service.enabled_apis), "run.googleapis.com") && contains(keys(google_project_service.enabled_apis), "storage.googleapis.com")
    error_message = "Cloud Run execution mode must enable run.googleapis.com and storage.googleapis.com."
  }

  assert {
    condition     = !contains(keys(google_project_service.enabled_apis), "aiplatform.googleapis.com")
    error_message = "Cloud Run execution mode must not enable aiplatform.googleapis.com in terraform/modules/wif."
  }

  assert {
    condition     = length(google_project_iam_member.vertex_ai_user) == 0
    error_message = "WIF Service Account must not be granted roles/aiplatform.user in cloud_run mode."
  }

  assert {
    condition     = length(google_cloud_run_v2_job_iam_member.cloud_run_job_executor) == 1 && google_cloud_run_v2_job_iam_member.cloud_run_job_executor[0].role == "roles/run.jobsExecutorWithOverrides" && google_cloud_run_v2_job_iam_member.cloud_run_job_executor[0].name == "codemender-runner" && google_cloud_run_v2_job_iam_member.cloud_run_job_executor[0].location == "us-central1"
    error_message = "Job-scoped roles/run.jobsExecutorWithOverrides must be bound to the WIF Service Account on the target Cloud Run Job in cloud_run mode."
  }

  assert {
    condition     = length(google_project_iam_member.cloud_run_viewer) == 1 && google_project_iam_member.cloud_run_viewer[0].role == "roles/run.viewer" && google_project_iam_member.cloud_run_viewer[0].project == "test-codemender-project"
    error_message = "Project-level roles/run.viewer must be bound to the WIF Service Account for Cloud Run operation polling in cloud_run mode."
  }

  assert {
    condition     = length(google_storage_bucket_iam_member.transit_bucket_access) == 1 && google_storage_bucket_iam_member.transit_bucket_access[0].bucket == "cm-transit-bucket" && google_storage_bucket_iam_member.transit_bucket_access[0].role == "roles/storage.objectUser"
    error_message = "WIF Service Account must be granted roles/storage.objectUser on the GCS transit bucket."
  }

  assert {
    condition     = length(google_service_account_iam_member.cloud_run_runtime_sa_act_as) == 1 && alltrue([for b in google_service_account_iam_member.cloud_run_runtime_sa_act_as : b.role == "roles/iam.serviceAccountUser"])
    error_message = "WIF Service Account must be granted roles/iam.serviceAccountUser on the Cloud Run runtime Service Account."
  }
}

run "multiple_principal_subpaths_scoping" {
  command = plan

  variables {
    oidc_attribute_condition = "assertion.repository in [\"test-org/repo-a\",\"test-org/repo-b\"]"
    wif_principal_subpaths = [
      "attribute.repository/test-org/repo-a",
      "attribute.repository/test-org/repo-b",
    ]
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.attribute_condition == "assertion.repository in [\"test-org/repo-a\",\"test-org/repo-b\"]"
    error_message = "Provider attribute condition does not match expected repository list scoping."
  }

  assert {
    condition     = length(google_service_account_iam_member.wif_principal_binding) == 2 && contains(keys(google_service_account_iam_member.wif_principal_binding), "attribute.repository/test-org/repo-a") && contains(keys(google_service_account_iam_member.wif_principal_binding), "attribute.repository/test-org/repo-b")
    error_message = "WIF IAM bindings must be created for each principal subpath."
  }
}

run "cloud_run_mode_requires_gcs_transit_bucket_name" {
  command = plan

  variables {
    execution_mode          = "cloud_run"
    gcs_transit_bucket_name = ""
    cloud_run_job_name      = "codemender-runner"
    cloud_run_job_location  = "us-central1"
  }

  expect_failures = [
    var.gcs_transit_bucket_name,
  ]
}

run "cloud_run_mode_requires_cloud_run_job_name" {
  command = plan

  variables {
    execution_mode          = "cloud_run"
    gcs_transit_bucket_name = "cm-transit-bucket"
    cloud_run_job_name      = ""
    cloud_run_job_location  = "us-central1"
  }

  expect_failures = [
    var.cloud_run_job_name,
  ]
}

run "cloud_run_mode_requires_cloud_run_job_location" {
  command = plan

  variables {
    execution_mode          = "cloud_run"
    gcs_transit_bucket_name = "cm-transit-bucket"
    cloud_run_job_name      = "codemender-runner"
    cloud_run_job_location  = ""
  }

  expect_failures = [
    var.cloud_run_job_location,
  ]
}

run "invalid_execution_mode_rejected" {
  command = plan

  variables {
    execution_mode = "gke"
  }

  expect_failures = [
    var.execution_mode,
  ]
}

run "empty_oidc_attribute_condition_rejected" {
  command = plan

  variables {
    oidc_attribute_condition = "   "
  }

  expect_failures = [
    var.oidc_attribute_condition,
  ]
}

run "wildcard_wif_principal_subpath_rejected" {
  command = plan

  variables {
    wif_principal_subpaths = ["attribute.repository_owner/*"]
  }

  expect_failures = [
    var.wif_principal_subpaths,
  ]
}

run "oidc_jwks_and_audiences_default_omitted" {
  command = plan

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].jwks_json == null
    error_message = "Expected oidc.jwks_json to be null (live discovery) when oidc_jwks_json is omitted."
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].allowed_audiences == null
    error_message = "Expected oidc.allowed_audiences to be null when oidc_allowed_audiences is omitted."
  }
}

run "oidc_jwks_whitespace_and_empty_audiences_omitted" {
  command = plan

  variables {
    oidc_jwks_json         = "   \n\t  "
    oidc_allowed_audiences = []
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].jwks_json == null
    error_message = "Expected oidc.jwks_json to be null when oidc_jwks_json is whitespace-only."
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].allowed_audiences == null
    error_message = "Expected oidc.allowed_audiences to be null when oidc_allowed_audiences is empty."
  }
}

run "oidc_jwks_empty_and_null_audiences_omitted" {
  command = plan

  variables {
    oidc_jwks_json         = ""
    oidc_allowed_audiences = null
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].jwks_json == null
    error_message = "Expected oidc.jwks_json to be null when oidc_jwks_json is empty."
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].allowed_audiences == null
    error_message = "Expected oidc.allowed_audiences to be null when oidc_allowed_audiences is null."
  }
}

run "oidc_jwks_inline_pretty_printed_canonicalized" {
  command = plan

  variables {
    oidc_jwks_json = <<-EOT
      {
        "keys": [
          {
            "use": "sig",
            "kty": "RSA",
            "kid": "synthetic-rsa-1",
            "alg": "RS256",
            "n": "synthetic-public-rsa-modulus-placeholder",
            "e": "AQAB"
          },
          {
            "y": "synthetic-public-ec-y-placeholder",
            "x": "synthetic-public-ec-x-placeholder",
            "kty": "EC",
            "kid": "synthetic-ec-1",
            "crv": "P-256"
          }
        ]
      }
    EOT
    oidc_allowed_audiences = [
      "https://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/codemender-wif-pool/providers/codemender-wif-provider",
      "https://sts.googleapis.com",
    ]
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].jwks_json == "{\"keys\":[{\"alg\":\"RS256\",\"e\":\"AQAB\",\"kid\":\"synthetic-rsa-1\",\"kty\":\"RSA\",\"n\":\"synthetic-public-rsa-modulus-placeholder\",\"use\":\"sig\"},{\"crv\":\"P-256\",\"kid\":\"synthetic-ec-1\",\"kty\":\"EC\",\"x\":\"synthetic-public-ec-x-placeholder\",\"y\":\"synthetic-public-ec-y-placeholder\"}]}"
    error_message = "Expected inline pretty-printed JWKS to be normalized to compact canonical JSON."
  }

  assert {
    condition = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].allowed_audiences == tolist([
      "https://iam.googleapis.com/projects/123456789/locations/global/workloadIdentityPools/codemender-wif-pool/providers/codemender-wif-provider",
      "https://sts.googleapis.com",
    ])
    error_message = "Expected oidc.allowed_audiences to match the supplied list."
  }
}

run "oidc_jwks_file_path_canonicalized" {
  command = plan

  variables {
    oidc_jwks_json = "tests/fixtures/valid_jwks.json"
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].jwks_json == "{\"keys\":[{\"alg\":\"RS256\",\"e\":\"AQAB\",\"kid\":\"synthetic-rsa-1\",\"kty\":\"RSA\",\"n\":\"synthetic-public-rsa-modulus-placeholder\",\"use\":\"sig\"},{\"crv\":\"P-256\",\"kid\":\"synthetic-ec-1\",\"kty\":\"EC\",\"x\":\"synthetic-public-ec-x-placeholder\",\"y\":\"synthetic-public-ec-y-placeholder\"}]}"
    error_message = "Expected file-path JWKS to be loaded and normalized to compact canonical JSON."
  }
}

run "oidc_jwks_absent_and_null_kids_allowed" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = "RSA"
          n   = "synthetic-public-rsa-modulus-1"
          e   = "AQAB"
        },
        {
          kty = "EC"
          kid = null
          crv = "P-256"
          x   = "synthetic-public-ec-x-1"
          y   = "synthetic-public-ec-y-1"
        },
      ]
    })
  }

  assert {
    condition     = google_iam_workload_identity_pool_provider.wif_provider.oidc[0].jwks_json != null
    error_message = "Expected JWKS entries with absent or null kid values to be accepted."
  }
}

run "oidc_jwks_eight_keys_accepted" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        for i in range(8) : {
          kty = "RSA"
          kid = "synthetic-kid-${i}"
          n   = "synthetic-modulus-${i}"
          e   = "AQAB"
        }
      ]
    })
  }

  assert {
    condition     = length(jsondecode(google_iam_workload_identity_pool_provider.wif_provider.oidc[0].jwks_json).keys) == 8
    error_message = "Expected JWKS with exactly 8 keys to be accepted."
  }
}

run "oidc_jwks_invalid_json_rejected" {
  command = plan

  variables {
    oidc_jwks_json = "{not-valid-json"
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_missing_file_path_rejected" {
  command = plan

  variables {
    oidc_jwks_json = "tests/fixtures/does_not_exist.json"
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_non_object_root_rejected" {
  command = plan

  variables {
    oidc_jwks_json = "[]"
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_missing_keys_field_rejected" {
  command = plan

  variables {
    oidc_jwks_json = "{}"
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_non_list_keys_rejected" {
  command = plan

  variables {
    oidc_jwks_json = "{\"keys\":\"not-a-list\"}"
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_object_keys_rejected" {
  command = plan

  variables {
    oidc_jwks_json = "{\"keys\":{\"k1\":{\"kty\":\"RSA\",\"n\":\"synthetic\",\"e\":\"AQAB\"}}}"
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_non_object_key_entry_rejected" {
  command = plan

  variables {
    oidc_jwks_json = "{\"keys\":[123]}"
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_empty_keys_rejected" {
  command = plan

  variables {
    oidc_jwks_json = "{\"keys\":[]}"
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_nine_keys_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        for i in range(9) : {
          kty = "RSA"
          kid = "synthetic-kid-${i}"
          n   = "synthetic-modulus-${i}"
          e   = "AQAB"
        }
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_unsupported_kty_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = "oct"
          kid = "synthetic-oct-1"
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_non_primitive_kty_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = ["RSA"]
          kid = "synthetic-bad-kty-1"
          n   = "synthetic-modulus"
          e   = "AQAB"
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_duplicate_kid_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = "RSA"
          kid = "synthetic-dup"
          n   = "synthetic-modulus-1"
          e   = "AQAB"
        },
        {
          kty = "RSA"
          kid = "synthetic-dup"
          n   = "synthetic-modulus-2"
          e   = "AQAB"
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_private_field_d_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = "RSA"
          kid = "synthetic-priv-1"
          n   = "synthetic-modulus"
          e   = "AQAB"
          d   = "synthetic-private-placeholder"
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_symmetric_field_k_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = "RSA"
          kid = "synthetic-sym-1"
          n   = "synthetic-modulus"
          e   = "AQAB"
          k   = "synthetic-symmetric-placeholder"
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_private_field_null_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = "RSA"
          kid = "synthetic-priv-null-1"
          n   = "synthetic-modulus"
          e   = "AQAB"
          oth = null
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_x5c_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = "RSA"
          kid = "synthetic-x5c-1"
          n   = "synthetic-modulus"
          e   = "AQAB"
          x5c = ["synthetic-cert-placeholder"]
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_x5t_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty = "RSA"
          kid = "synthetic-x5t-1"
          n   = "synthetic-modulus"
          e   = "AQAB"
          x5t = "synthetic-thumbprint-placeholder"
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_jwks_x5t_s256_rejected" {
  command = plan

  variables {
    oidc_jwks_json = jsonencode({
      keys = [
        {
          kty        = "RSA"
          kid        = "synthetic-x5t-s256-1"
          n          = "synthetic-modulus"
          e          = "AQAB"
          "x5t#S256" = "synthetic-thumbprint-s256-placeholder"
        },
      ]
    })
  }

  expect_failures = [
    google_iam_workload_identity_pool_provider.wif_provider,
  ]
}

run "oidc_allowed_audiences_empty_entry_rejected" {
  command = plan

  variables {
    oidc_allowed_audiences = ["https://sts.googleapis.com", ""]
  }

  expect_failures = [
    var.oidc_allowed_audiences,
  ]
}

run "oidc_allowed_audiences_whitespace_entry_rejected" {
  command = plan

  variables {
    oidc_allowed_audiences = ["   \t  "]
  }

  expect_failures = [
    var.oidc_allowed_audiences,
  ]
}

run "oidc_allowed_audiences_null_entry_rejected" {
  command = plan

  variables {
    oidc_allowed_audiences = ["https://sts.googleapis.com", null]
  }

  expect_failures = [
    var.oidc_allowed_audiences,
  ]
}

