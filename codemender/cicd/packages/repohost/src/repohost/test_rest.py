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

# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
# Governing: docs/openspec/specs/tech/systems/codemender-runner/spec.md#req-0001

"""Unit tests for repohost.rest shared HTTP helpers."""

import datetime
import json
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import certifi
import requests

from repohost.models import (
    RepoHostAuthError,
    RepoHostError,
    RepoHostRateLimitError,
)
from repohost.rest import (
    check_response,
    create_session,
    get_pages,
    parse_json,
    parse_utc_timestamp,
    validate_ca_bundle,
    validate_https_url,
)

# Public test-only self-signed CA certificate (CN=codemender-test-ca.invalid);
# no private key is stored or used.
_TEST_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBXjCCAQSgAwIBAgIBATAKBggqhkjOPQQDAjAlMSMwIQYDVQQDDBpjb2RlbWVu\n"
    "ZGVyLXRlc3QtY2EuaW52YWxpZDAgFw0yNjAxMDEwMDAwMDBaGA8yMTI1MTIwODAw\n"
    "MDAwMFowJTEjMCEGA1UEAwwaY29kZW1lbmRlci10ZXN0LWNhLmludmFsaWQwWTAT\n"
    "BgcqhkjOPQIBBggqhkjOPQMBBwNCAATAdodio/bQon3Jouuth2yuKVd6WxXbPJ11\n"
    "7ZO1PBoT+DOsGwBewmlhFqC7S37ztjuVqmBGVclc8Dhzw8ovqd9moyMwITAPBgNV\n"
    "HRMBAf8EBTADAQH/MA4GA1UdDwEB/wQEAwIBBjAKBggqhkjOPQQDAgNIADBFAiA6\n"
    "eocG2xd5ECiitYpuRBOKCIDnvXTlSB/Z0vmFzT3RvQIhAMWUreiBrERzU2VfmOWu\n"
    "lR99fDjY8Ij207uNpNabOmta\n"
    "-----END CERTIFICATE-----\n"
)

# Public test-only empty CRL (CN=codemender-test-ca.invalid) with no X.509 cert.
_TEST_CRL_PEM = (
    "-----BEGIN X509 CRL-----\n"
    "MIGvMFYCAQEwCgYIKoZIzj0EAwIwJTEjMCEGA1UEAwwaY29kZW1lbmRlci10ZXN0\n"
    "LWNhLmludmFsaWQXDTI2MDEwMTAwMDAwMFoYDzIxMjUxMjA4MDAwMDAwWjAKBggq\n"
    "hkjOPQQDAgNJADBGAiEAziuOrOfpLJAByOEC7rdREZ2RAjTQVdY7W8ty6qWaXb0C\n"
    "IQDJ2cqcEjd1AAvvGEO9wduS1XjLvA6h23mJA4R9Zm7+bA==\n"
    "-----END X509 CRL-----\n"
)


def _mock_response(
    json_body=None, status_code=200, links=None, text=None, headers=None
):
  response = MagicMock(spec=requests.Response)
  response.status_code = status_code
  response.json.return_value = json_body
  response.links = links if links is not None else {}
  response.headers = headers if headers is not None else {}
  response.text = (
      text
      if text is not None
      else (json.dumps(json_body) if json_body is not None else "")
  )
  return response


class TestRepoHostRest(unittest.TestCase):
  """Unit tests for pagination, error mapping, and secret scrubbing in rest."""

  def setUp(self):
    self.mock_session = MagicMock(spec=requests.Session)
    self.api_url = "https://gitlab.example.com/api/v4"
    self.headers = {
        "Accept": "application/json",
        "PRIVATE-TOKEN": "glpat-secret-token-123",
    }
    self.tokens = ("glpat-secret-token-123", "ci-job-token-secret-999", "")

  def test_get_pages_follows_same_origin_links_and_link_header(self):
    first_url = (
        "https://gitlab.example.com/api/v4/projects/12345"
        "/merge_requests/42/notes"
    )
    second_url = (
        "https://gitlab.example.com:443/api/v4/projects/12345"
        "/merge_requests/42/notes?page=2"
    )
    third_url = (
        "HTTPS://GitLab.Example.COM/api/v4/projects/12345"
        "/merge_requests/42/notes?page=3"
    )
    self.mock_session.get.side_effect = [
        _mock_response(
            [{"id": 1}],
            links={"next": {"url": second_url}},
        ),
        _mock_response(
            [{"id": 2}],
            headers={
                "Link": (
                    f'<{first_url}>; rel="prev", <{third_url}>; rel="next"'
                )
            },
        ),
        _mock_response([{"id": 3}]),
    ]
    results = get_pages(
        self.mock_session,
        first_url,
        "MR notes",
        api_url=self.api_url,
        headers=self.headers,
        tokens=self.tokens,
        host_name="GitLab",
    )
    self.assertEqual(results, [{"id": 1}, {"id": 2}, {"id": 3}])
    requested_urls = [
        call_args.args[0]
        for call_args in self.mock_session.get.call_args_list
    ]
    self.assertEqual(requested_urls, [first_url, second_url, third_url])
    for call_args in self.mock_session.get.call_args_list:
      self.assertFalse(call_args.kwargs.get("allow_redirects"))

  def test_get_pages_enforces_maximum_page_limit(self):
    url = "https://gitlab.example.com/api/v4/projects/12345/notes"
    self.mock_session.get.return_value = _mock_response(
        [{"id": 1}],
        links={"next": {"url": f"{url}?page=2"}},
    )
    with self.assertRaises(RepoHostError) as error_context:
      get_pages(
          self.mock_session,
          url,
          "MR notes with glpat-secret-token-123",
          api_url=self.api_url,
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitLab",
          max_pages=2,
      )
    self.assertEqual(self.mock_session.get.call_count, 2)
    self.assertIn("limit", str(error_context.exception).lower())
    self.assertNotIn("glpat-secret-token-123", str(error_context.exception))

  def test_get_pages_rejects_cross_origin_urls_and_scrubs_secrets(self):
    cross_origin_urls = [
        (
            "https://evil.example.com/api/v4/projects/12345/notes"
            "?private_token=glpat-secret-token-123"
        ),
        "http://gitlab.example.com/api/v4/projects/12345/notes?page=2",
        "https://gitlab.example.com:8443/api/v4/projects/12345/notes?page=2",
        "https://gitlab.example.com:badport/api/v4/projects/12345/notes?page=2",
        "/api/v4/projects/12345/notes?page=2",
    ]
    for bad_url in cross_origin_urls:
      with self.subTest(bad_url=bad_url):
        self.mock_session.get.reset_mock()
        self.mock_session.get.return_value = _mock_response(
            [{"id": 1}],
            links={"next": {"url": bad_url}},
        )
        with self.assertRaises(RepoHostError) as error_context:
          get_pages(
              self.mock_session,
              "https://gitlab.example.com/api/v4/projects/12345/notes",
              "MR notes",
              api_url=self.api_url,
              headers=self.headers,
              tokens=self.tokens,
              host_name="GitLab",
          )
        error_message = str(error_context.exception)
        self.assertIn("origin", error_message.lower())
        self.assertNotIn("glpat-secret-token-123", error_message)
        self.assertEqual(self.mock_session.get.call_count, 1)

    # Initial URL is also checked before making any HTTP call.
    self.mock_session.get.reset_mock()
    with self.assertRaises(RepoHostError):
      get_pages(
          self.mock_session,
          "https://evil.example.com/api/v4/projects/12345/notes",
          "MR notes",
          api_url=self.api_url,
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitLab",
      )
    self.assertEqual(self.mock_session.get.call_count, 0)

  def test_error_mapping_and_secret_scrubbing(self):
    error_cases = [
        (
            "401_unauthorized",
            _mock_response(
                status_code=401,
                text=(
                    "Unauthorized token glpat-secret-token-123 or "
                    "ci-job-token-secret-999"
                ),
            ),
            RepoHostAuthError,
        ),
        (
            "403_forbidden_with_remaining_quota",
            _mock_response(
                status_code=403,
                text="403 Forbidden",
                headers={"RateLimit-Remaining": "5"},
            ),
            RepoHostAuthError,
        ),
        (
            "429_too_many_requests",
            _mock_response(status_code=429, text="Too Many Requests"),
            RepoHostRateLimitError,
        ),
        (
            "403_ratelimit_header_zero",
            _mock_response(
                status_code=403,
                text="Forbidden",
                headers={"RateLimit-Remaining": "0"},
            ),
            RepoHostRateLimitError,
        ),
        (
            "403_x_ratelimit_header_zero",
            _mock_response(
                status_code=403,
                text="Forbidden",
                headers={"X-RateLimit-Remaining": "0"},
            ),
            RepoHostRateLimitError,
        ),
        (
            "403_abuse_detection_body",
            _mock_response(
                status_code=403,
                text="You have triggered an abuse detection mechanism.",
            ),
            RepoHostRateLimitError,
        ),
        (
            "404_not_found",
            _mock_response(status_code=404, text="404 Not Found"),
            RepoHostError,
        ),
        (
            "302_redirect_rejected",
            _mock_response(
                status_code=302,
                text="Redirecting with glpat-secret-token-123",
            ),
            RepoHostError,
        ),
        (
            "500_server_error",
            _mock_response(
                status_code=500,
                text="Server error with glpat-secret-token-123",
            ),
            RepoHostError,
        ),
    ]
    for case_name, response, expected_exception_type in error_cases:
      with self.subTest(case_name=case_name):
        with self.assertRaises(expected_exception_type) as error_context:
          check_response(
              response,
              "request with ci-job-token-secret-999",
              self.tokens,
              host_name="GitLab",
          )
        self.assertIs(type(error_context.exception), expected_exception_type)
        error_message = str(error_context.exception)
        self.assertNotIn("glpat-secret-token-123", error_message)
        self.assertNotIn("ci-job-token-secret-999", error_message)
        self.assertIn("[REDACTED]", error_message)

  def test_request_exception_scrubs_secrets(self):
    connection_error = requests.ConnectionError(
        "HTTPSConnectionPool failed: glpat-secret-token-123 / "
        "ci-job-token-secret-999"
    )
    self.mock_session.get.side_effect = connection_error
    with self.assertRaises(RepoHostError) as error_context:
      get_pages(
          self.mock_session,
          "https://gitlab.example.com/api/v4/projects/12345/notes",
          "notes",
          api_url=self.api_url,
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitLab",
      )
    self.assertIs(error_context.exception.__cause__, connection_error)
    error_message = str(error_context.exception)
    self.assertNotIn("glpat-secret-token-123", error_message)
    self.assertNotIn("ci-job-token-secret-999", error_message)
    self.assertIn("[REDACTED]", error_message)

  def test_parse_json_invalid_json_scrubs_secrets(self):
    html_response = _mock_response(
        status_code=200,
        text="<html>Sign in glpat-secret-token-123</html>",
    )
    decode_error = json.JSONDecodeError(
        "Expecting value", html_response.text, 0
    )
    html_response.json.side_effect = decode_error
    with self.assertRaises(RepoHostError) as error_context:
      parse_json(html_response, "test json", self.tokens)
    self.assertIs(error_context.exception.__cause__, decode_error)
    error_message = str(error_context.exception)
    self.assertNotIn("glpat-secret-token-123", error_message)
    self.assertIn("[REDACTED]", error_message)

  def test_parse_utc_timestamp_normalizes_iso_and_datetime_values(self):
    expected = datetime.datetime(
        2026, 11, 18, 10, 0, 0, tzinfo=datetime.timezone.utc
    )
    expected_ms = datetime.datetime(
        2026, 11, 18, 10, 0, 0, 123000, tzinfo=datetime.timezone.utc
    )
    offset_tz = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
    valid_cases = [
        ("utc_Z", "2026-11-18T10:00:00Z", expected),
        ("utc_lowercase_z", "  2026-11-18T10:00:00z  ", expected),
        ("utc_ms_Z", "2026-11-18T10:00:00.123Z", expected_ms),
        ("offset_string", "2026-11-18T15:30:00+05:30", expected),
        ("naive_string", "2026-11-18T10:00:00", expected),
        ("utc_datetime", expected, expected),
        (
            "offset_datetime",
            datetime.datetime(2026, 11, 18, 15, 30, 0, tzinfo=offset_tz),
            expected,
        ),
        (
            "naive_datetime",
            datetime.datetime(2026, 11, 18, 10, 0, 0),
            expected,
        ),
    ]
    for label, raw_value, want in valid_cases:
      with self.subTest(label=label):
        parsed = parse_utc_timestamp(raw_value)
        self.assertEqual(parsed, want)
        assert parsed is not None
        self.assertEqual(parsed.tzinfo, datetime.timezone.utc)

    for invalid in (None, "", "   ", "not-a-timestamp", 12345, ["2026-01-01"]):
      with self.subTest(invalid=invalid):
        self.assertIsNone(parse_utc_timestamp(invalid))


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
class TestValidateHttpsUrl(unittest.TestCase):
  """Unit tests for strict HTTPS endpoint validation and normalization."""

  def test_normalizes_valid_https_urls(self):
    cases = [
        (
            "https://VCS.EXAMPLE.COM/api/v3/",
            "https://vcs.example.com/api/v3",
        ),
        (
            "  HTTPS://Api.GitHub.COM///  ",
            "https://api.github.com",
        ),
        (
            "https://api.github.com",
            "https://api.github.com",
        ),
        (
            "https://vcs.example.com:8443/Enterprise/api/v3/",
            "https://vcs.example.com:8443/Enterprise/api/v3",
        ),
        (
            "https://vcs.example.com:443/api/v3",
            "https://vcs.example.com:443/api/v3",
        ),
        (
            "https://vcs.example.com:1",
            "https://vcs.example.com:1",
        ),
        (
            "https://vcs.example.com:65535/api/v4",
            "https://vcs.example.com:65535/api/v4",
        ),
        (
            "https://[2001:DB8::1]:8443/api/v3/",
            "https://[2001:db8::1]:8443/api/v3",
        ),
        (
            "https://[::1]/",
            "https://[::1]",
        ),
    ]
    for raw_url, expected in cases:
      with self.subTest(raw_url=raw_url):
        self.assertEqual(validate_https_url(raw_url), expected)

  def test_rejects_insecure_and_malformed_urls(self):
    invalid_urls = [
        None,
        123,
        True,
        "",
        "   ",
        "http://vcs.example.com/api/v3",
        "ftp://vcs.example.com/api/v3",
        "javascript:alert(1)",
        "//vcs.example.com/api/v3",
        "https:vcs.example.com/api/v3",
        "https://",
        "https:///api/v3",
        "https://[]/api/v3",
        "https://user@vcs.example.com/api/v3",
        "https://user:pass@vcs.example.com/api/v3",
        "https://:pass@vcs.example.com/api/v3",
        "https://@vcs.example.com/api/v3",
        "https://vcs.example.com/api/v3?foo=1",
        "https://vcs.example.com/api/v3?",
        "https://vcs.example.com/api/v3#frag",
        "https://vcs.example.com/api/v3#",
        "https://vcs.example.com/api v3",
        "https://vcs\u00a0.example.com/api/v3",
        "https://vcs.example.com/api/v3\r\n",
        "\thttps://vcs.example.com/api/v3\t",
        "https://vcs.example.com/api\x00/v3",
        "https://vcs.example.com/api\x1f/v3",
        "https://vcs.example.com/api\x7f/v3",
        "https://vcs.example.com/api\x85/v3",
        "https://vcs.example.com\\api/v3",
        "https://vcs.example.com:/api/v3",
        "https://vcs.example.com:0/api/v3",
        "https://vcs.example.com:65536/api/v3",
        "https://vcs.example.com:99999/api/v3",
        "https://vcs.example.com:abc/api/v3",
        "https://vcs.example.com:+443/api/v3",
        "https://vcs.example.com:4_4_3/api/v3",
        "https://vcs.example.com:443:8443/api/v3",
        "https://[::1/api/v3",
        "https://[::1]extra/api/v3",
    ]
    for bad_url in invalid_urls:
      with self.subTest(bad_url=bad_url):
        with self.assertRaises(RepoHostError):
          validate_https_url(bad_url)

  def test_rejects_userinfo_and_scrubs_secrets_from_errors(self):
    for bad_url in (
        "https://alice:super-secret-pass@vcs.example.com/api/v3",
        "http://alice:super-secret-pass@vcs.example.com/api/v3",
    ):
      with self.subTest(bad_url=bad_url):
        with self.assertRaises(RepoHostError) as ctx:
          validate_https_url(bad_url, label="API URL")
        self.assertNotIn("super-secret-pass", str(ctx.exception))

    with self.assertRaises(RepoHostError) as ctx:
      validate_https_url(
          "http://vcs.example.com/tok-secret-42",
          label="host tok-secret-42",
          tokens=("tok-secret-42",),
      )
    self.assertNotIn("tok-secret-42", str(ctx.exception))
    self.assertIn("[REDACTED]", str(ctx.exception))


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
class TestPaginationPrefixAndRedirects(unittest.TestCase):
  """Unit tests for API path-prefix pagination guards and redirect blocking."""

  def setUp(self):
    self.mock_session = MagicMock(spec=requests.Session)
    self.api_url = "https://vcs.example.com/api/v3"
    self.headers = {"Authorization": "Bearer ghp-secret-token-777"}
    self.tokens = ("ghp-secret-token-777",)

  def test_allows_exact_prefix_and_subpaths_and_normalizes_api_url(self):
    first_url = "https://vcs.example.com/api/v3"
    second_url = "https://vcs.example.com/api/v3/"
    third_url = "https://vcs.example.com/api/v3/repos/o/r/issues?page=2"
    self.mock_session.get.side_effect = [
        _mock_response(
            [{"id": 1}],
            headers={"Link": f'<{second_url}>; rel="next"'},
        ),
        _mock_response(
            [{"id": 2}],
            headers={"Link": f'<{third_url}>; rel="next"'},
        ),
        _mock_response([{"id": 3}]),
    ]
    results = get_pages(
        self.mock_session,
        first_url,
        "issues",
        api_url="  HTTPS://VCS.EXAMPLE.COM/api/v3///  ",
        headers=self.headers,
        tokens=self.tokens,
        host_name="GitHub",
    )
    self.assertEqual(results, [{"id": 1}, {"id": 2}, {"id": 3}])
    for call_args in self.mock_session.get.call_args_list:
      self.assertIs(call_args.kwargs.get("allow_redirects"), False)

  def test_allows_any_leading_slash_path_when_base_path_empty(self):
    first_url = "https://api.github.com/repos/o/r/issues"
    second_url = "https://api.github.com/"
    self.mock_session.get.side_effect = [
        _mock_response(
            [{"id": 1}],
            headers={"Link": f'<{second_url}>; rel="next"'},
        ),
        _mock_response([{"id": 2}]),
    ]
    results = get_pages(
        self.mock_session,
        first_url,
        "issues",
        api_url="https://api.github.com/",
        headers=self.headers,
        tokens=self.tokens,
        host_name="GitHub",
    )
    self.assertEqual(results, [{"id": 1}, {"id": 2}])

    # Empty path on the same origin is rejected.
    self.mock_session.get.reset_mock(side_effect=True)
    self.mock_session.get.return_value = _mock_response(
        [{"id": 1}],
        headers={"Link": '<https://api.github.com?page=2>; rel="next"'},
    )
    with self.assertRaises(RepoHostError):
      get_pages(
          self.mock_session,
          first_url,
          "issues",
          api_url="https://api.github.com",
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitHub",
      )
    self.assertEqual(self.mock_session.get.call_count, 1)

  def test_rejects_sibling_prefix_traversal_and_unsafe_next_links(self):
    bad_next_urls = [
        "https://vcs.example.com/api/v30/items?page=2&t=ghp-secret-token-777",
        "https://vcs.example.com/api/v4/items?page=2",
        "https://vcs.example.com/login",
        "https://vcs.example.com/",
        "https://vcs.example.com/api/v3/../admin/users?page=2",
        "https://vcs.example.com/api/v3/%2e%2e/admin/users?page=2",
        "https://vcs.example.com/api/v3/%2E%2E/admin",
        "https://vcs.example.com/api/v3/items/..",
        "https://user:ghp-secret-token-777@vcs.example.com/api/v3/items?p=2",
        "https://vcs.example.com/api/v3/items?p=2\r\n",
        "https://vcs.example.com/api/v3/items?p=2\r\nX-Injected: 1",
        "https://vcs.example.com/api/v3/items with space",
        "https://vcs.example.com/api/v3\\items",
    ]
    first_url = "https://vcs.example.com/api/v3/items"
    for bad_url in bad_next_urls:
      with self.subTest(bad_url=bad_url):
        self.mock_session.get.reset_mock()
        self.mock_session.get.return_value = _mock_response(
            [{"id": 1}],
            headers={"Link": f'<{bad_url}>; rel="next"'},
        )
        with self.assertRaises(RepoHostError) as ctx:
          get_pages(
              self.mock_session,
              first_url,
              "items",
              api_url=self.api_url,
              headers=self.headers,
              tokens=self.tokens,
              host_name="GitHub",
          )
        self.assertEqual(self.mock_session.get.call_count, 1)
        self.assertNotIn("ghp-secret-token-777", str(ctx.exception))

  def test_rejects_invalid_api_url_and_initial_url_before_request(self):
    with self.assertRaises(RepoHostError):
      get_pages(
          self.mock_session,
          "http://vcs.example.com/api/v3/items",
          "items",
          api_url="http://vcs.example.com/api/v3",
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitHub",
      )
    with self.assertRaises(RepoHostError):
      get_pages(
          self.mock_session,
          "https://vcs.example.com/api/v30/items",
          "items",
          api_url=self.api_url,
          headers=self.headers,
          tokens=self.tokens,
          host_name="GitHub",
      )
    self.assertEqual(self.mock_session.get.call_count, 0)

  def test_rejects_3xx_redirects_without_following_and_scrubs_tokens(self):
    for status_code in (301, 302, 303, 307, 308):
      with self.subTest(status_code=status_code):
        self.mock_session.get.reset_mock()
        self.mock_session.get.return_value = _mock_response(
            status_code=status_code,
            text="Found https://evil.example/ghp-secret-token-777",
            headers={"Location": "https://evil.example/ghp-secret-token-777"},
        )
        with self.assertRaises(RepoHostError) as ctx:
          get_pages(
              self.mock_session,
              "https://vcs.example.com/api/v3/items",
              "items",
              api_url=self.api_url,
              headers=self.headers,
              tokens=self.tokens,
              host_name="GitHub",
          )
        self.assertEqual(self.mock_session.get.call_count, 1)
        self.assertIs(
            self.mock_session.get.call_args.kwargs.get("allow_redirects"),
            False,
        )
        message = str(ctx.exception)
        self.assertIn(str(status_code), message)
        self.assertNotIn("ghp-secret-token-777", message)


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
class TestCustomCaAndSession(unittest.TestCase):
  """Unit tests for fail-closed custom CA validation and session creation."""

  def setUp(self):
    self._tmpdir = tempfile.TemporaryDirectory()
    self.addCleanup(self._tmpdir.cleanup)
    self.root = Path(self._tmpdir.name).resolve()
    self.workspace = self.root / "workspace"
    self.workspace.mkdir()
    self.outside = self.root / "certs"
    self.outside.mkdir()
    self.valid_ca = self.outside / "custom-ca.pem"
    self.valid_ca.write_text(_TEST_CA_PEM, encoding="utf-8")
    self.clean_env = {"GITHUB_WORKSPACE": "", "CI_PROJECT_DIR": ""}

  def test_default_session_uses_certifi_and_ignores_ssl_cert_file(self):
    expected_ders = set(
        ssl.create_default_context(cafile=certifi.where()).get_ca_certs(
            binary_form=True
        )
    )
    with patch.dict(
        os.environ, {"SSL_CERT_FILE": "/nonexistent/should-be-ignored.pem"}
    ):
      session = create_session(None, env=self.clean_env)
    self.assertIs(type(session), requests.Session)
    self.assertEqual(session.verify, certifi.where())
    self.assertTrue(session.trust_env)
    adapter = session.get_adapter("https://vcs.example.com")
    ctx = adapter.ssl_context
    self.assertTrue(ctx.check_hostname)
    self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
    self.assertEqual(set(ctx.get_ca_certs(binary_form=True)), expected_ders)

  def test_custom_ca_appends_onto_certifi_preserving_public_roots(self):
    default_ders = set(
        ssl.create_default_context(cafile=certifi.where()).get_ca_certs(
            binary_form=True
        )
    )
    custom_der = ssl.PEM_cert_to_DER_cert(_TEST_CA_PEM)
    self.assertNotIn(custom_der, default_ders)

    session = create_session(
        self.valid_ca,
        env={"GITHUB_WORKSPACE": str(self.workspace), "CI_PROJECT_DIR": ""},
    )
    self.assertIs(session.verify, True)
    adapter = session.get_adapter("https://vcs.example.com")
    ctx = adapter.ssl_context
    self.assertTrue(ctx.check_hostname)
    self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
    loaded_ders = set(ctx.get_ca_certs(binary_form=True))
    self.assertTrue(default_ders.issubset(loaded_ders))
    self.assertIn(custom_der, loaded_ders)
    self.assertEqual(len(loaded_ders), len(default_ders) + 1)

  def test_accepts_external_symlink_sibling_dir_spaces_and_certifi_dup(self):
    link = self.outside / "ca-link.pem"
    os.symlink(self.valid_ca, link)
    self.assertEqual(
        validate_ca_bundle(f"  {link}  ", env=self.clean_env),
        os.path.realpath(self.valid_ca),
    )

    sibling_dir = self.root / "workspace-other"
    sibling_dir.mkdir()
    sibling_ca = sibling_dir / "ca.pem"
    sibling_ca.write_text(_TEST_CA_PEM, encoding="utf-8")
    self.assertEqual(
        validate_ca_bundle(
            sibling_ca,
            env={"GITHUB_WORKSPACE": str(self.workspace)},
        ),
        os.path.realpath(sibling_ca),
    )

    # A valid PEM already present in certifi still succeeds.
    session = create_session(certifi.where(), env=self.clean_env)
    self.assertIs(session.verify, True)

  def test_adapter_pins_ssl_context_and_blocks_verify_disable(self):
    session = create_session(self.valid_ca, env=self.clean_env)
    adapter = session.get_adapter("https://vcs.example.com")
    ctx = adapter.ssl_context

    # Direct poolmanager and proxy managers (requests 2.31.x and 2.32.2+).
    self.assertIs(adapter.poolmanager.connection_pool_kw["ssl_context"], ctx)
    http_proxy_mgr = adapter.proxy_manager_for("http://proxy.example.com:8080")
    self.assertIs(http_proxy_mgr.connection_pool_kw["ssl_context"], ctx)
    https_proxy_mgr = adapter.proxy_manager_for(
        "https://proxy.example.com:8443"
    )
    self.assertIs(https_proxy_mgr.connection_pool_kw["ssl_context"], ctx)
    self.assertIs(https_proxy_mgr.proxy_ssl_context, ctx)

    prepared = requests.Request(
        "GET", "https://vcs.example.com/api/v3"
    ).prepare()
    if hasattr(
        requests.adapters.HTTPAdapter, "build_connection_pool_key_attributes"
    ):
      _, pool_kwargs = adapter.build_connection_pool_key_attributes(
          prepared, "/env/unvalidated.pem"
      )
      self.assertIs(pool_kwargs["ssl_context"], ctx)
      self.assertEqual(pool_kwargs["cert_reqs"], "CERT_REQUIRED")
      self.assertNotIn("ca_certs", pool_kwargs)
      self.assertNotIn("ca_cert_dir", pool_kwargs)

      with self.assertRaises(RepoHostError):
        adapter.build_connection_pool_key_attributes(prepared, False)

    fake_conn = MagicMock()
    adapter.cert_verify(
        fake_conn,
        "https://vcs.example.com/api/v3",
        "/env/unvalidated.pem",
        None,
    )
    self.assertEqual(fake_conn.cert_reqs, "CERT_REQUIRED")
    self.assertIsNone(fake_conn.ca_certs)
    self.assertIsNone(fake_conn.ca_cert_dir)
    self.assertIs(fake_conn.ssl_context, ctx)

    for disabled in (False, 0):
      with self.subTest(disabled=disabled):
        with self.assertRaises(RepoHostError):
          adapter.cert_verify(
              fake_conn, "https://vcs.example.com/api/v3", disabled, None
          )
        with self.assertRaises(RepoHostError):
          adapter.send(prepared, verify=disabled)

    with self.assertRaises(RepoHostError):
      session.get("https://vcs.example.com/api/v3", verify=False)

    # Env-merged REQUESTS_CA_BUNDLE is ignored while HTTPS_PROXY still merges.
    with patch.dict(
        os.environ,
        {
            "REQUESTS_CA_BUNDLE": str(self.workspace / "evil.pem"),
            "HTTPS_PROXY": "http://proxy.example.com:8080",
        },
        clear=False,
    ):
      merged = session.merge_environment_settings(
          prepared.url, {}, None, None, None
      )
      self.assertEqual(
          merged["proxies"].get("https"), "http://proxy.example.com:8080"
      )
      ok_response = requests.Response()
      ok_response.status_code = 200
      ok_response._content = b"{}"
      with patch.object(
          requests.adapters.HTTPAdapter,
          "send",
          return_value=ok_response,
      ) as super_send:
        session.get("https://vcs.example.com/api/v3")
      self.assertIs(super_send.call_args.kwargs["verify"], True)

  def test_rejects_booleans_boolean_strings_empty_and_invalid_types(self):
    invalid_values = [
        True,
        False,
        0,
        1,
        b"/tmp/ca.pem",
        ["/tmp/ca.pem"],
        {"ca": "/tmp/ca.pem"},
        "",
        "   ",
        "true",
        "TRUE",
        "True",
        "false",
        "FALSE",
        "False",
        "  false  ",
        "0",
        "1",
        "yes",
        "YES",
        "no",
        "NO",
        f"{self.valid_ca}\x00",
        f"{self.valid_ca}\n",
    ]
    for bad_value in invalid_values:
      with self.subTest(bad_value=bad_value):
        with self.assertRaises(RepoHostError):
          validate_ca_bundle(bad_value, env=self.clean_env)
        with self.assertRaises(RepoHostError):
          create_session(bad_value, env=self.clean_env)

  def test_rejects_missing_directory_non_regular_and_unreadable_files(self):
    missing = self.outside / "does-not-exist.pem"
    with self.assertRaises(RepoHostError):
      create_session(missing, env=self.clean_env)

    with self.assertRaises(RepoHostError):
      create_session(self.outside, env=self.clean_env)

    loop_a = self.outside / "loop-a.pem"
    loop_b = self.outside / "loop-b.pem"
    os.symlink(loop_b, loop_a)
    os.symlink(loop_a, loop_b)
    with self.assertRaises(RepoHostError):
      validate_ca_bundle(loop_a, env=self.clean_env)

    if hasattr(os, "mkfifo"):
      fifo = self.outside / "ca.fifo"
      os.mkfifo(fifo)
      with self.assertRaises(RepoHostError):
        validate_ca_bundle(fifo, env=self.clean_env)

    if hasattr(os, "geteuid") and os.geteuid() != 0:
      unreadable = self.outside / "unreadable.pem"
      unreadable.write_text(_TEST_CA_PEM, encoding="utf-8")
      unreadable.chmod(0o000)
      self.addCleanup(lambda: unreadable.chmod(0o600))
      with self.assertRaises(RepoHostError):
        create_session(unreadable, env=self.clean_env)

  def test_rejects_invalid_pem_contents(self):
    der_bytes = ssl.PEM_cert_to_DER_cert(_TEST_CA_PEM)
    bad_files = [
        ("empty.pem", b""),
        ("garbage.pem", b"not a pem certificate\n"),
        (
            "corrupt.pem",
            b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        ),
        (
            "truncated.pem",
            b"-----BEGIN CERTIFICATE-----\n",
        ),
        (
            "key-only.pem",
            b"-----BEGIN "
            b"PRIVATE KEY-----\nAAAA\n-----END "
            b"PRIVATE KEY-----\n",
        ),
        ("der.crt", der_bytes),
        ("crl-only.pem", _TEST_CRL_PEM.encode("ascii")),
    ]
    for name, content in bad_files:
      with self.subTest(name=name):
        path = self.outside / name
        path.write_bytes(content)
        with self.assertRaises(RepoHostError):
          validate_ca_bundle(path, env=self.clean_env)
        with self.assertRaises(RepoHostError):
          create_session(path, env=self.clean_env)

  def test_rejects_workspace_and_ci_project_dir_paths_and_symlinks(self):
    ws_ca = self.workspace / "ca.pem"
    ws_ca.write_text(_TEST_CA_PEM, encoding="utf-8")
    nested_dir = self.workspace / "sub"
    nested_dir.mkdir()
    nested_ca = nested_dir / "ca.pem"
    nested_ca.write_text(_TEST_CA_PEM, encoding="utf-8")

    symlink_into_ws = self.outside / "symlink-into-ws.pem"
    os.symlink(ws_ca, symlink_into_ws)

    ws_symlink = self.root / "workspace-link"
    os.symlink(self.workspace, ws_symlink)

    relative_into_ws = str(self.outside / ".." / "workspace" / "ca.pem")

    for var_name in ("GITHUB_WORKSPACE", "CI_PROJECT_DIR"):
      env = {var_name: str(self.workspace)}
      for candidate in (
          self.workspace,
          ws_ca,
          nested_ca,
          symlink_into_ws,
          relative_into_ws,
      ):
        with self.subTest(var_name=var_name, candidate=str(candidate)):
          with self.assertRaises(RepoHostError):
            create_session(candidate, env=env)

      # Workspace env var itself is a symlink resolving to workspace directory.
      with self.subTest(var_name=var_name, symlinked_workspace=True):
        with self.assertRaises(RepoHostError):
          create_session(ws_ca, env={var_name: str(ws_symlink)})

      # Reads from os.environ when env is omitted.
      with self.subTest(var_name=var_name, via_os_environ=True):
        with patch.dict(os.environ, env, clear=False):
          with self.assertRaises(RepoHostError):
            create_session(symlink_into_ws)

    # Whitespace-only workspace vars are ignored.
    self.assertEqual(
        validate_ca_bundle(
            self.valid_ca,
            env={"GITHUB_WORKSPACE": "   ", "CI_PROJECT_DIR": "\t"},
        ),
        os.path.realpath(self.valid_ca),
    )


if __name__ == "__main__":
  unittest.main()
