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

# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0004
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0007
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0008
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0010

"""Unit tests for repohost.github.client."""

import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import MagicMock, patch
import zipfile

from codemender.vcs.git import SuggestionHunk
import requests
from repohost.formatting import (
    FINDING_TAG_RE,
    STICKY_SUMMARY_MARKER,
    code_fence,
    finding_tag,
    format_patch_comment,
    verify_tag,
)
import repohost.github as github_pkg
from repohost.github import client as github
from repohost.github.client import (
    GITHUB_API_URL,
    GITHUB_CA_BUNDLE_ENV_VARS,
    GITHUB_SERVER_URL,
    GitHubAuthError,
    GitHubClientError,
    GitHubRateLimitError,
    MAX_ARTIFACT_ZIP_BYTES,
    MAX_COMMENT_BODY_CHARS,
    ReviewResult,
    create_github_session,
    create_review_with_suggestions,
    delete_codemender_review_comments,
    delete_review_comment,
    fetch_finding_sarif_from_artifact,
    get_pr_diff_line_ranges,
    get_review_comment,
    get_sticky_comment_body,
    list_verify_comments,
    post_or_update_sticky_comment,
    post_patch_comment,
    react_to_review_comment,
    reply_to_comment,
    resolve_api_url,
    resolve_ca_bundle,
    resolve_server_url,
    retry_on_exception,
    truncate_comment_body,
    update_review_comment,
)
from repohost.models import RepoHostError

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

_CLEAN_GITHUB_ENV = {
    "GITHUB_API_URL": "",
    "GITHUB_SERVER_URL": "",
    "CODEMENDER_GITHUB_CA_BUNDLE": "",
    "REQUESTS_CA_BUNDLE": "",
    "CURL_CA_BUNDLE": "",
    "SSL_CERT_FILE": "",
}


def _response(
    json_body,
    status_code=200,
    links=None,
    text=None,
    headers=None,
    content=b"",
):
  resp = MagicMock()
  resp.status_code = status_code
  resp.json.return_value = json_body
  resp.links = links or {}
  resp.headers = dict(headers) if headers is not None else {}
  resp.raise_for_status.return_value = None
  resp.text = text if text is not None else ""
  resp.content = content
  resp.iter_content.return_value = [content] if content else []
  return resp


def _sample_zip_bytes(finding_id="aabbcc112233", rule_id="R1"):
  sarif_doc = {
      "version": "2.1.0",
      "runs": [{
          "tool": {"driver": {"name": "cm", "rules": [{"id": rule_id}]}},
          "results": [{
              "ruleId": rule_id,
              "level": "error",
              "message": {"text": "boom"},
              "partialFingerprints": {"primaryLocationLineHash": finding_id},
              "locations": [{
                  "physicalLocation": {
                      "artifactLocation": {"uri": "src/a.py"},
                      "region": {"startLine": 5},
                  }
              }],
          }],
      }],
  }
  buf = io.BytesIO()
  with zipfile.ZipFile(buf, "w") as zf:
    zf.writestr("findings/finding_1.sarif", json.dumps(sarif_doc))
  return buf.getvalue()


class TestReExports(unittest.TestCase):

  def test_github_package_reexports_client_symbols(self):
    expected_symbols = {
        "FINDING_TAG_RE": FINDING_TAG_RE,
        "GITHUB_API_URL": GITHUB_API_URL,
        "GITHUB_CA_BUNDLE_ENV_VARS": GITHUB_CA_BUNDLE_ENV_VARS,
        "GITHUB_SERVER_URL": GITHUB_SERVER_URL,
        "MAX_COMMENT_BODY_CHARS": MAX_COMMENT_BODY_CHARS,
        "ReviewResult": ReviewResult,
        "STICKY_SUMMARY_MARKER": STICKY_SUMMARY_MARKER,
        "code_fence": code_fence,
        "create_github_session": create_github_session,
        "create_review_with_suggestions": create_review_with_suggestions,
        "delete_codemender_review_comments": delete_codemender_review_comments,
        "delete_review_comment": delete_review_comment,
        "finding_tag": finding_tag,
        "format_patch_comment": format_patch_comment,
        "get_pr_diff_line_ranges": get_pr_diff_line_ranges,
        "post_or_update_sticky_comment": post_or_update_sticky_comment,
        "post_patch_comment": post_patch_comment,
        "reply_to_comment": reply_to_comment,
        "resolve_api_url": resolve_api_url,
        "resolve_ca_bundle": resolve_ca_bundle,
        "resolve_server_url": resolve_server_url,
        "retry_on_exception": retry_on_exception,
        "truncate_comment_body": truncate_comment_body,
    }
    for name, obj in expected_symbols.items():
      self.assertIs(getattr(github_pkg, name), obj)


class TestTruncateAndFormatting(unittest.TestCase):

  def test_truncate_comment_body(self):
    self.assertEqual(truncate_comment_body("hello"), "hello")
    body = "```\n" + ("x\n" * MAX_COMMENT_BODY_CHARS)
    result = truncate_comment_body(body)
    self.assertLessEqual(len(result), MAX_COMMENT_BODY_CHARS)
    self.assertIn("truncated", result)
    before_notice = result.split("\n\n---\n")[0]
    self.assertEqual(before_notice.count("```") % 2, 0)


@patch.object(github.time, "sleep", lambda _: None)
class TestGitHubApi(unittest.TestCase):

  def setUp(self):
    env_patcher = patch.dict(os.environ, _CLEAN_GITHUB_ENV, clear=False)
    env_patcher.start()
    self.addCleanup(env_patcher.stop)

  @patch.object(github.requests, "Session")
  def test_posts_and_updates_sticky_comment_with_pagination(self, mock_session_cls):
    session = mock_session_cls.return_value.__enter__.return_value
    session.get.return_value = _response([{"id": 1, "body": "unrelated"}])
    session.post.return_value = _response({"html_url": "https://x/c/2"}, 201)

    self.assertEqual(
        post_or_update_sticky_comment("tok", "o/r", 7, "hi"), "https://x/c/2"
    )
    self.assertTrue(
        session.post.call_args.kwargs["json"]["body"].startswith(STICKY_SUMMARY_MARKER)
    )

    session.get.side_effect = [
        _response(
            [{"id": 1, "user": {"type": "User"}, "body": STICKY_SUMMARY_MARKER}],
            links={
                "next": {
                    "url": (
                        f"{GITHUB_API_URL}/repos/o/r/issues/7/comments"
                        "?per_page=100&page=2"
                    )
                }
            },
        ),
        _response(
            [{"id": 99, "user": {"type": "Bot"}, "body": STICKY_SUMMARY_MARKER}]
        ),
    ]
    session.patch.return_value = _response({"html_url": "https://x/c/99"})
    self.assertEqual(
        post_or_update_sticky_comment("tok", "o/r", 7, "b"), "https://x/c/99"
    )

  @patch.object(github.requests, "Session")
  def test_delete_codemender_review_comments_and_pr_diff_ranges(
      self, mock_session_cls
  ):
    session = mock_session_cls.return_value.__enter__.return_value
    session.get.return_value = _response([
        {
            "id": 1,
            "user": {"type": "Bot"},
            "body": "<!-- codemender-finding:aabbcc112233 -->\n```suggestion\nx\n```",
            "html_url": "https://c/1",
        },
        {
            "id": 2,
            "user": {"type": "Bot"},
            "in_reply_to_id": 1,
            "body": "This fix changes the same lines as the fix for finding 2.",
            "html_url": "https://c/2",
        },
        {
            "id": 3,
            "user": {"type": "Bot"},
            "in_reply_to_id": 1,
            "body": verify_tag("done", "aabbcc112233", "VERIFIED") + "\nVerified",
            "html_url": "https://c/3",
        },
        {
            "id": 4,
            "user": {"type": "User"},
            "in_reply_to_id": 1,
            "body": "@codemender verify",
            "html_url": "https://c/4",
        },
        {
            "id": 5,
            "user": {"type": "Bot"},
            "body": "Unrelated bot comment from another integration",
            "html_url": "https://c/5",
        },
    ])
    session.delete.return_value = _response({}, 204)

    deleted = delete_codemender_review_comments("o/r", 7, "tok")
    self.assertEqual(deleted, 3)
    deleted_urls = [c.args[0] for c in session.delete.call_args_list]
    # Replies (2, 3) are deleted before root comment (1); user/unrelated comments (4, 5) are untouched.
    self.assertEqual(
        deleted_urls,
        [
            f"{GITHUB_API_URL}/repos/o/r/pulls/comments/2",
            f"{GITHUB_API_URL}/repos/o/r/pulls/comments/3",
            f"{GITHUB_API_URL}/repos/o/r/pulls/comments/1",
        ],
    )
    self.assertFalse(delete_review_comment("o/r", 0, "tok"))

    session.get.return_value = _response([
        {
            "filename": "src/app.py",
            "status": "modified",
            "patch": "@@ -1,2 +10,3 @@\n line10\n+line11\n line12",
        }
    ])
    ranges = get_pr_diff_line_ranges("o/r", 7, "tok")
    self.assertEqual(ranges, {"src/app.py": {10, 11, 12}})

  @patch.object(github.requests, "Session")
  def test_create_review_and_post_patch_comment_fallback(self, mock_session_cls):
    session = mock_session_cls.return_value.__enter__.return_value
    session.post.return_value = _response({"html_url": "https://r/1", "id": 5}, 200)
    session.get.return_value = _response([{"id": 11}])
    res = create_review_with_suggestions(
        "o/r",
        7,
        "tok",
        "deadbeef",
        [SuggestionHunk("src/app.py", 2, 3, ["fixed"])],
        "**Fix 1**",
        "<!-- codemender-finding:aabbcc112233 -->",
    )
    self.assertTrue(res.ok)
    self.assertEqual(res.url, "https://r/1")
    self.assertEqual(res.comment_id, 11)
    self.assertEqual(session.post.call_args.kwargs["json"]["body"], "")
    self.assertIn(
        "<!-- codemender-finding:aabbcc112233 -->",
        session.post.call_args.kwargs["json"]["comments"][0]["body"],
    )

    # Line comment fails with 422 -> falls back to file-level comment.
    session.post.reset_mock()
    session.post.side_effect = [
        _response({}, 422),
        _response({"html_url": "https://c/file", "id": 9}, 201),
    ]
    patched = post_patch_comment(
        "o/r", 7, "tok", "deadbeef", "src/app.py", 42, "body"
    )
    self.assertTrue(patched.ok)
    self.assertEqual(patched.url, "https://c/file")
    self.assertEqual(
        session.post.call_args_list[1].kwargs["json"]["subject_type"], "file"
    )

  @patch.object(github.requests, "Session")
  def test_verify_comment_helpers(self, mock_session_cls):
    session = mock_session_cls.return_value.__enter__.return_value

    session.patch.return_value = _response({"html_url": "https://c/55", "id": 55})
    updated = update_review_comment("o/r", 55, "tok", "updated")
    self.assertTrue(updated.ok)
    self.assertEqual(updated.comment_id, 55)

    session.post.return_value = _response({"id": 1}, 201)
    self.assertTrue(react_to_review_comment("o/r", 55, "tok", "eyes"))

    session.get.return_value = _response({"id": 55, "body": "parent"})
    self.assertEqual(get_review_comment("o/r", 55, "tok"), {"id": 55, "body": "parent"})

    session.get.return_value = _response([
        {
            "id": 88,
            "user": {"type": "Bot"},
            "body": verify_tag("done", "aabbcc112233", "DISMISSED") + "\nDismissed",
            "html_url": "https://c/88",
            "updated_at": "2026-10-16T12:00:00Z",
        },
        {
            "id": 89,
            "user": {"type": "User"},
            "body": verify_tag("in-progress", "aabbcc112233"),
        },
    ])
    verifies = list_verify_comments("o/r", 7, "tok")
    self.assertEqual(len(verifies), 1)
    self.assertEqual(verifies[0].finding_id, "aabbcc112233")
    self.assertEqual(verifies[0].state, "done")
    self.assertEqual(verifies[0].status, "DISMISSED")

    session.get.return_value = _response([
        {"id": 8, "user": {"type": "User"}, "body": f"{STICKY_SUMMARY_MARKER}\n### Spoofed"},
        {"id": 9, "user": {"type": "Bot"}, "body": f"{STICKY_SUMMARY_MARKER}\n### Summary"},
    ])
    self.assertIn("### Summary", get_sticky_comment_body("o/r", 7, "tok"))

  @patch.object(github.requests, "Session")
  def test_fetch_finding_sarif_from_artifact(self, mock_session_cls):
    session = mock_session_cls.return_value.__enter__.return_value
    sarif_doc = {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "cm", "rules": [{"id": "R1"}]}},
            "results": [{
                "ruleId": "R1",
                "level": "error",
                "message": {"text": "boom"},
                "partialFingerprints": {"primaryLocationLineHash": "aabbcc112233"},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": "src/a.py"},
                        "region": {"startLine": 5},
                    }
                }],
            }],
        }],
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
      zf.writestr("findings/finding_1.sarif", json.dumps(sarif_doc))
    zip_bytes = buf.getvalue()
    zip_resp = _response(
        {},
        200,
        headers={"Content-Length": str(len(zip_bytes))},
        content=zip_bytes,
    )
    session.get.side_effect = [
        _response({"artifacts": [{"id": 101, "expired": False}]}),
        zip_resp,
    ]
    found = fetch_finding_sarif_from_artifact("o/r", 7, "tok", "aabbcc112233")
    self.assertIsNotNone(found)
    self.assertEqual(found["runs"][0]["results"][0]["ruleId"], "R1")

  @patch.object(github.requests, "Session")
  def test_fetch_finding_sarif_auth_error_401(self, mock_session_cls):
    session = mock_session_cls.return_value.__enter__.return_value
    session.get.return_value = _response(None, 401, text="Bad credentials")
    with self.assertRaises(GitHubAuthError):
      fetch_finding_sarif_from_artifact("o/r", 7, "tok", "f1")

  @patch.object(github.requests, "Session")
  def test_fetch_finding_sarif_rate_limit_403(self, mock_session_cls):
    session = mock_session_cls.return_value.__enter__.return_value
    session.get.return_value = _response(
        None, 403, text="API rate limit exceeded"
    )
    with self.assertRaises(GitHubRateLimitError):
      fetch_finding_sarif_from_artifact("o/r", 7, "tok", "f1")

  @patch.object(github.requests, "Session")
  def test_fetch_finding_sarif_server_error_500(self, mock_session_cls):
    session = mock_session_cls.return_value.__enter__.return_value
    session.get.return_value = _response(
        None, 500, text="Internal Server Error"
    )
    with self.assertRaises(GitHubClientError):
      fetch_finding_sarif_from_artifact("o/r", 7, "tok", "f1")


class _RecordingAdapter(requests.adapters.BaseAdapter):
  """Minimal requests adapter capturing prepared requests offline."""

  def __init__(self, responses):
    super().__init__()
    self._responses = list(responses)
    self.sent = []

  def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
    del stream, timeout, verify, cert, proxies
    self.sent.append(request)
    status_code, headers, body = self._responses.pop(0)
    resp = requests.Response()
    resp.status_code = status_code
    resp.url = request.url
    resp.request = request
    resp.headers.update(headers)
    resp.raw = io.BytesIO(body)
    resp.encoding = "utf-8"
    return resp

  def close(self):
    pass


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
@patch.object(github.time, "sleep", lambda _: None)
class TestEndpointAndCaResolution(unittest.TestCase):

  def setUp(self):
    self._tmp = tempfile.TemporaryDirectory()
    self.addCleanup(self._tmp.cleanup)
    self.tmp_path = Path(self._tmp.name)

  def test_resolve_api_url_precedence_and_normalization(self):
    self.assertEqual(resolve_api_url(env={}), "https://api.github.com")
    self.assertEqual(
        resolve_api_url(env={"GITHUB_API_URL": "   ", "GITHUB_SERVER_URL": ""}),
        "https://api.github.com",
    )
    self.assertEqual(
        resolve_api_url(env={"GITHUB_SERVER_URL": "https://GITHUB.COM/"}),
        "https://api.github.com",
    )
    self.assertEqual(
        resolve_api_url(env={"GITHUB_SERVER_URL": "https://github.com:443/"}),
        "https://api.github.com",
    )
    self.assertEqual(
        resolve_api_url(env={"GITHUB_SERVER_URL": "https://ghes.example.com/"}),
        "https://ghes.example.com/api/v3",
    )
    self.assertEqual(
        resolve_api_url(
            env={"GITHUB_SERVER_URL": "  https://GHES.EXAMPLE.COM:8443///  "}
        ),
        "https://ghes.example.com:8443/api/v3",
    )
    self.assertEqual(
        resolve_api_url(
            env={
                "GITHUB_API_URL": " https://GHES.EXAMPLE.COM/api/v3/ ",
                "GITHUB_SERVER_URL": "http://ignored.example.com",
            }
        ),
        "https://ghes.example.com/api/v3",
    )
    self.assertEqual(
        resolve_api_url(
            "https://explicit.example.com/api/v3/",
            env={"GITHUB_API_URL": "http://ignored.example.com"},
        ),
        "https://explicit.example.com/api/v3",
    )

  def test_resolve_api_url_and_server_url_fail_closed_on_invalid_inputs(self):
    bad_urls = [
        "",
        "   ",
        "http://ghes.example.com/api/v3",
        "https://user:pass@ghes.example.com/api/v3",
        "https://ghes.example.com/api/v3?a=1",
        "https://ghes.example.com/api/v3#frag",
        "https://ghes.example.com/api/v3\n",
        "https://ghes.example.com\\api/v3",
    ]
    for bad in bad_urls:
      with self.subTest(explicit_api=bad):
        with self.assertRaises(RepoHostError):
          resolve_api_url(bad, env={})
      with self.subTest(explicit_server=bad):
        with self.assertRaises(RepoHostError):
          resolve_server_url(bad, env={})

    with self.assertRaises(RepoHostError) as ctx:
      resolve_api_url(
          env={"GITHUB_API_URL": "http://secret-tok.example.com/api/v3"},
          tokens=("secret-tok",),
      )
    self.assertNotIn("secret-tok", str(ctx.exception))

    with self.assertRaises(RepoHostError):
      resolve_api_url(env={"GITHUB_SERVER_URL": "http://ghes.example.com"})

    self.assertEqual(resolve_server_url(env={}), "https://github.com")
    self.assertEqual(
        resolve_server_url(env={"GITHUB_SERVER_URL": "   "}),
        "https://github.com",
    )
    self.assertEqual(
        resolve_server_url(
            env={"GITHUB_SERVER_URL": "https://GHES.EXAMPLE.COM/"}
        ),
        "https://ghes.example.com",
    )

  @patch.object(github.requests, "Session")
  def test_call_time_switching_and_fail_closed_without_requests(
      self, mock_session_cls
  ):
    session = mock_session_cls.return_value.__enter__.return_value
    session.delete.return_value = _response({}, 204)

    with patch.dict(
        os.environ,
        {**_CLEAN_GITHUB_ENV, "GITHUB_SERVER_URL": "https://ghes1.example.com/"},
        clear=False,
    ):
      self.assertTrue(delete_review_comment("o/r", 1, "tok"))
      self.assertEqual(
          session.delete.call_args.args[0],
          "https://ghes1.example.com/api/v3/repos/o/r/pulls/comments/1",
      )
      self.assertFalse(session.delete.call_args.kwargs["allow_redirects"])

    with patch.dict(
        os.environ,
        {**_CLEAN_GITHUB_ENV, "GITHUB_API_URL": "https://ghes2.example.com/api/v3/"},
        clear=False,
    ):
      self.assertTrue(delete_review_comment("o/r", 2, "tok"))
      self.assertEqual(
          session.delete.call_args.args[0],
          "https://ghes2.example.com/api/v3/repos/o/r/pulls/comments/2",
      )

    session.reset_mock()
    with patch.dict(
        os.environ,
        {**_CLEAN_GITHUB_ENV, "GITHUB_API_URL": "http://ghes.example.com/api/v3"},
        clear=False,
    ):
      with self.assertRaises(GitHubClientError):
        post_or_update_sticky_comment("tok", "o/r", 7, "body")
      with self.assertRaises(GitHubClientError):
        get_pr_diff_line_ranges("o/r", 7, "tok")
      with self.assertRaises(GitHubClientError):
        fetch_finding_sarif_from_artifact("o/r", 7, "tok", "f1")
    session.get.assert_not_called()
    session.post.assert_not_called()

  def test_ca_bundle_precedence_no_fallthrough_and_node_untouched(self):
    ca_files = {}
    for name in ("primary", "requests", "curl", "ssl"):
      p = self.tmp_path / f"{name}.pem"
      p.write_text(_TEST_CA_PEM, encoding="utf-8")
      ca_files[name] = str(p)

    full_env = {
        "CODEMENDER_GITHUB_CA_BUNDLE": ca_files["primary"],
        "REQUESTS_CA_BUNDLE": ca_files["requests"],
        "CURL_CA_BUNDLE": ca_files["curl"],
        "SSL_CERT_FILE": ca_files["ssl"],
        "NODE_EXTRA_CA_CERTS": "/etc/ssl/node-unchanged.pem",
    }
    self.assertEqual(resolve_ca_bundle(env=full_env), ca_files["primary"])
    self.assertEqual(
        resolve_ca_bundle(env={**full_env, "CODEMENDER_GITHUB_CA_BUNDLE": " "}),
        ca_files["requests"],
    )
    self.assertEqual(
        resolve_ca_bundle(
            env={
                **full_env,
                "CODEMENDER_GITHUB_CA_BUNDLE": "",
                "REQUESTS_CA_BUNDLE": "",
            }
        ),
        ca_files["curl"],
    )
    self.assertEqual(
        resolve_ca_bundle(
            env={
                **full_env,
                "CODEMENDER_GITHUB_CA_BUNDLE": "",
                "REQUESTS_CA_BUNDLE": "",
                "CURL_CA_BUNDLE": "",
            }
        ),
        ca_files["ssl"],
    )
    self.assertIsNone(resolve_ca_bundle(env={}))

    # Invalid highest-precedence values MUST fail closed with no fallthrough.
    workspace = self.tmp_path / "workspace"
    workspace.mkdir()
    ws_ca = workspace / "ca.pem"
    ws_ca.write_text(_TEST_CA_PEM, encoding="utf-8")
    for bad_val in ("false", str(self.tmp_path / "missing.pem"), str(ws_ca)):
      with self.subTest(bad_val=bad_val):
        with self.assertRaises(RepoHostError) as ctx:
          create_github_session(
              env={
                  "CODEMENDER_GITHUB_CA_BUNDLE": bad_val,
                  "SSL_CERT_FILE": ca_files["ssl"],
                  "GITHUB_WORKSPACE": str(workspace),
              }
          )
        self.assertIn("CODEMENDER_GITHUB_CA_BUNDLE", str(ctx.exception))

    # Valid custom CA appends onto certifi and never alters NODE_EXTRA_CA_CERTS.
    with patch.dict(
        os.environ,
        {
            **_CLEAN_GITHUB_ENV,
            "CODEMENDER_GITHUB_CA_BUNDLE": ca_files["primary"],
            "NODE_EXTRA_CA_CERTS": "/etc/ssl/node-unchanged.pem",
            "GITHUB_WORKSPACE": str(workspace),
        },
        clear=False,
    ):
      base_sess = create_github_session(env={"GITHUB_WORKSPACE": str(workspace)})
      custom_sess = create_github_session()
      self.assertEqual(
          os.environ["NODE_EXTRA_CA_CERTS"], "/etc/ssl/node-unchanged.pem"
      )
      base_count = base_sess.get_adapter("https://").ssl_context.cert_store_stats()["x509_ca"]
      custom_count = custom_sess.get_adapter("https://").ssl_context.cert_store_stats()["x509_ca"]
      self.assertGreater(custom_count, base_count)
      base_sess.close()
      custom_sess.close()

    # Invalid CA in client helper fails closed without retrying or HTTP call.
    with patch.dict(
        os.environ,
        {
            **_CLEAN_GITHUB_ENV,
            "CODEMENDER_GITHUB_CA_BUNDLE": "false",
            "SSL_CERT_FILE": ca_files["ssl"],
        },
        clear=False,
    ):
      with self.assertRaises(GitHubClientError):
        post_or_update_sticky_comment("tok", "o/r", 7, "hi")


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
@patch.object(github.time, "sleep", lambda _: None)
class TestRedirectBlockingAndPagination(unittest.TestCase):

  def setUp(self):
    env_patcher = patch.dict(
        os.environ,
        {**_CLEAN_GITHUB_ENV, "GITHUB_API_URL": "https://ghes.example.com/api/v3"},
        clear=False,
    )
    env_patcher.start()
    self.addCleanup(env_patcher.stop)

  @patch.object(github.requests, "Session")
  def test_standard_rest_calls_disable_redirects_and_reject_3xx(
      self, mock_session_cls
  ):
    session = mock_session_cls.return_value.__enter__.return_value
    redirect_resp = _response(
        {}, 302, headers={"Location": "https://evil.example.com/steal"}
    )

    session.get.return_value = redirect_resp
    self.assertIsNone(get_review_comment("o/r", 10, "tok"))
    self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
    self.assertEqual(session.get.call_count, 1)

    session.get.reset_mock()
    self.assertIsNone(get_pr_diff_line_ranges("o/r", 7, "tok"))
    self.assertFalse(session.get.call_args.kwargs["allow_redirects"])
    self.assertEqual(session.get.call_count, 1)

    session.post.return_value = redirect_resp
    res = reply_to_comment("o/r", 7, "tok", 10, "hi")
    self.assertFalse(res.ok)
    self.assertEqual(res.status, 302)
    self.assertFalse(session.post.call_args.kwargs["allow_redirects"])
    self.assertEqual(session.post.call_count, 1)

    session.patch.return_value = redirect_resp
    upd = update_review_comment("o/r", 10, "tok", "hi")
    self.assertFalse(upd.ok)
    self.assertEqual(upd.status, 302)
    self.assertFalse(session.patch.call_args.kwargs["allow_redirects"])
    self.assertEqual(session.patch.call_count, 1)

    session.delete.return_value = redirect_resp
    self.assertFalse(delete_review_comment("o/r", 10, "tok"))
    self.assertFalse(session.delete.call_args.kwargs["allow_redirects"])
    self.assertEqual(session.delete.call_count, 1)

    # Sticky comment POST returning 302 fails closed (returns None) without retry.
    session.get.reset_mock()
    session.post.reset_mock()
    session.get.return_value = _response([])
    session.post.return_value = redirect_resp
    self.assertIsNone(post_or_update_sticky_comment("tok", "o/r", 7, "hi"))
    self.assertFalse(session.post.call_args.kwargs["allow_redirects"])
    self.assertEqual(session.post.call_count, 1)

    # Artifact listing returning 302 fails closed with GitHubClientError.
    session.get.reset_mock()
    session.get.return_value = redirect_resp
    with self.assertRaises(GitHubClientError):
      fetch_finding_sarif_from_artifact("o/r", 7, "tok", "f1")
    self.assertFalse(session.get.call_args.kwargs["allow_redirects"])

  @patch.object(github.requests, "Session")
  def test_ghes_path_prefix_pagination_accepts_v3_and_rejects_sibling_or_cross_origin(
      self, mock_session_cls
  ):
    session = mock_session_cls.return_value.__enter__.return_value
    session.get.side_effect = [
        _response(
            [{"filename": "a.py", "patch": "@@ -1 +1 @@\n+x"}],
            links={
                "next": {
                    "url": (
                        "https://ghes.example.com/api/v3/repos/o/r/pulls/7"
                        "/files?per_page=100&page=2"
                    )
                }
            },
        ),
        _response([{"filename": "b.py", "patch": "@@ -1 +2 @@\n+y"}]),
    ]
    self.assertEqual(
        get_pr_diff_line_ranges("o/r", 7, "tok"), {"a.py": {1}, "b.py": {2}}
    )

    for bad_next in (
        "https://ghes.example.com/api/v30/repos/o/r/pulls/7/files?page=2",
        "https://ghes.example.com/api/v3/../other",
        "https://other.example.com/api/v3/repos/o/r/pulls/7/files?page=2",
    ):
      with self.subTest(bad_next=bad_next):
        session.get.reset_mock()
        session.get.side_effect = [
            _response([], links={"next": {"url": bad_next}}),
        ]
        self.assertIsNone(get_pr_diff_line_ranges("o/r", 7, "tok"))
        self.assertEqual(session.get.call_count, 1)


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
class TestArtifactZipDownloadHardening(unittest.TestCase):

  def setUp(self):
    env_patcher = patch.dict(
        os.environ,
        {**_CLEAN_GITHUB_ENV, "GITHUB_API_URL": "https://ghes.example.com/api/v3"},
        clear=False,
    )
    env_patcher.start()
    self.addCleanup(env_patcher.stop)

  def _list_resp(self, art_id=10):
    return _response({"artifacts": [{"id": art_id, "expired": False}]})

  def test_single_hop_3xx_rfc1918_allowed_and_credentials_stripped(self):
    zip_bytes = _sample_zip_bytes()
    for status in (301, 302, 303, 307, 308):
      for target in (
          "https://10.20.0.5/blobs/10.zip?sig=sas-token",
          "https://172.16.4.8/blobs/10.zip?sig=sas-token",
          "https://192.168.1.9/blobs/10.zip?sig=sas-token",
          "https://[::ffff:10.20.0.5]/blobs/10.zip?sig=sas-token",
      ):
        with self.subTest(status=status, target=target):
          sess = requests.Session()
          sess.headers["Authorization"] = "Bearer session-level-token"
          sess.headers["Cookie"] = "session_cookie=preexisting"
          sess.auth = ("user", "pass")
          adapter = _RecordingAdapter([
              (
                  200,
                  {"Content-Type": "application/json"},
                  json.dumps({"artifacts": [{"id": 10, "expired": False}]}).encode(),
              ),
              (
                  status,
                  {
                      "Location": target,
                      "Set-Cookie": "ghes_sess=from_redirect; Path=/",
                  },
                  b"",
              ),
              (200, {"Content-Type": "application/zip"}, zip_bytes),
          ])
          sess.mount("https://", adapter)
          with patch.object(
              requests.sessions,
              "get_netrc_auth",
              return_value=("netrc-user", "netrc-pass"),
          ):
            found = fetch_finding_sarif_from_artifact(
                "o/r", 7, "ghs_secret_tok", "aabbcc112233", session=sess
            )
          self.assertIsNotNone(found)
          self.assertEqual(len(adapter.sent), 3)
          self.assertEqual(adapter.sent[2].url, target)
          lower_headers = {k.lower() for k in adapter.sent[2].headers}
          self.assertNotIn("authorization", lower_headers)
          self.assertNotIn("cookie", lower_headers)
          sess.close()

  def test_redirect_preserves_session_ssl_context_adapter(self):
    zip_bytes = _sample_zip_bytes()
    with tempfile.TemporaryDirectory() as tmp:
      ca_path = Path(tmp) / "internal.pem"
      ca_path.write_text(_TEST_CA_PEM, encoding="utf-8")
      sess = create_github_session(
          env={"CODEMENDER_GITHUB_CA_BUNDLE": str(ca_path), "GITHUB_WORKSPACE": ""}
      )
      expected_adapter = sess.get_adapter("https://")
      seen_requests = []
      responses = [
          (
              200,
              {"Content-Type": "application/json"},
              json.dumps({"artifacts": [{"id": 10, "expired": False}]}).encode(),
          ),
          (302, {"Location": "https://10.20.0.5/blobs/10.zip"}, b""),
          (200, {"Content-Type": "application/zip"}, zip_bytes),
      ]

      def _fake_send(request, **kwargs):
        del kwargs
        seen_requests.append(request)
        self.assertIs(sess.get_adapter(request.url), expected_adapter)
        code, hdrs, body = responses.pop(0)
        resp = requests.Response()
        resp.status_code = code
        resp.url = request.url
        resp.request = request
        resp.headers.update(hdrs)
        resp.raw = io.BytesIO(body)
        return resp

      with patch.object(expected_adapter, "send", side_effect=_fake_send):
        found = fetch_finding_sarif_from_artifact(
            "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
        )
      self.assertIsNotNone(found)
      self.assertEqual(len(seen_requests), 3)
      sess.close()

  def test_rejects_unsafe_or_malformed_redirect_targets_without_second_get(self):
    bad_locations = [
        None,
        "",
        "   ",
        "/relative/10.zip",
        "//evil.example.com/10.zip",
        "http://blobs.example.com/10.zip?sig=secret-sas",
        "ftp://blobs.example.com/10.zip",
        "https://user:pass@10.20.0.5/10.zip",
        "https://10.20.0.5/10.zip#frag",
        "https://10.20.0.5\\10.zip",
        "https://10.20.0.5/10.zip\r\n",
        "https://127.0.0.1/10.zip",
        "https://127.10.20.30/10.zip",
        "https://[::1]/10.zip",
        "https://169.254.169.254/latest/meta-data",
        "https://[fe80::1]/10.zip",
        "https://[fe80::1%25eth0]/10.zip",
        "https://0.0.0.0/10.zip",
        "https://0.1.2.3/10.zip",
        "https://[::]/10.zip",
        "https://[::ffff:127.0.0.1]/10.zip",
        "https://[::ffff:7f00:1]/10.zip",
        "https://[::ffff:169.254.169.254]/latest",
        "https://[::ffff:0.1.2.3]/10.zip",
        "https://localhost/10.zip",
        "https://sub.localhost./10.zip",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://metadata/latest",
    ]
    for loc in bad_locations:
      with self.subTest(location=loc):
        sess = MagicMock()
        headers = {"Location": loc} if loc is not None else {}
        sess.get.side_effect = [
            self._list_resp(),
            _response({}, 302, headers=headers),
        ]
        with self.assertRaises(GitHubClientError) as ctx:
          fetch_finding_sarif_from_artifact(
              "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
          )
        self.assertEqual(sess.get.call_count, 2)
        self.assertNotIn("secret-sas", str(ctx.exception))

  def test_rejects_unsupported_3xx_and_chained_redirects(self):
    for code in (300, 304, 305):
      with self.subTest(code=code):
        sess = MagicMock()
        sess.get.side_effect = [
            self._list_resp(),
            _response({}, code, headers={"Location": "https://10.20.0.5/a.zip"}),
        ]
        with self.assertRaises(GitHubClientError):
          fetch_finding_sarif_from_artifact(
              "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
          )
        self.assertEqual(sess.get.call_count, 2)

    sess = MagicMock()
    sess.get.side_effect = [
        self._list_resp(),
        _response({}, 302, headers={"Location": "https://10.20.0.5/hop1.zip"}),
        _response({}, 302, headers={"Location": "https://10.20.0.5/hop2.zip"}),
    ]
    with self.assertRaises(GitHubClientError):
      fetch_finding_sarif_from_artifact(
          "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
      )
    self.assertEqual(sess.get.call_count, 3)

  def test_dns_resolution_guards_and_proxy_aware_gaierror(self):
    zip_bytes = _sample_zip_bytes()

    # Hostname resolving to RFC 1918 is allowed.
    sess = MagicMock()
    sess.get.side_effect = [
        self._list_resp(),
        _response({}, 302, headers={"Location": "https://minio.internal/10.zip"}),
        _response({}, 200, content=zip_bytes),
    ]
    with patch.object(
        github.socket,
        "getaddrinfo",
        return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.1.5", 443))],
    ):
      self.assertIsNotNone(
          fetch_finding_sarif_from_artifact(
              "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
          )
      )

    # Mixed DNS results (one public/private + one blocked IP) are rejected.
    sess = MagicMock()
    sess.get.side_effect = [
        self._list_resp(),
        _response({}, 302, headers={"Location": "https://dual.example.com/10.zip"}),
    ]
    with patch.object(
        github.socket,
        "getaddrinfo",
        return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.1.5", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:169.254.169.254", 443, 0, 0)),
        ],
    ):
      with self.assertRaises(GitHubClientError):
        fetch_finding_sarif_from_artifact(
            "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
        )
    self.assertEqual(sess.get.call_count, 2)

    # Without a proxy, DNS gaierror fails closed.
    sess = MagicMock()
    sess.proxies = {}
    sess.trust_env = False
    sess.get.side_effect = [
        self._list_resp(),
        _response({}, 302, headers={"Location": "https://blobs.example.com/10.zip"}),
    ]
    with patch.object(
        github.socket, "getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")
    ):
      with self.assertRaises(GitHubClientError):
        fetch_finding_sarif_from_artifact(
            "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
        )
    self.assertEqual(sess.get.call_count, 2)

    # With a proxy configured for the target, gaierror is tolerated.
    sess = MagicMock()
    sess.proxies = {"https": "http://proxy.corp.example:8080"}
    sess.trust_env = False
    sess.get.side_effect = [
        self._list_resp(),
        _response({}, 302, headers={"Location": "https://blobs.example.com/10.zip"}),
        _response({}, 200, content=zip_bytes),
    ]
    with patch.object(
        github.socket, "getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")
    ):
      self.assertIsNotNone(
          fetch_finding_sarif_from_artifact(
              "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
          )
      )

    # Even with a proxy configured, blocked hostname/IP and resolved blocked IP fail.
    for target, side_effect in (
        ("https://169.254.169.254/latest", None),
        ("https://metadata.google.internal/x", None),
        ("https://localhost/10.zip", None),
        (
            "https://rebind.example.com/10.zip",
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
        ),
    ):
      with self.subTest(proxied_blocked=target):
        sess = MagicMock()
        sess.proxies = {"https": "http://proxy.corp.example:8080"}
        sess.trust_env = False
        sess.get.side_effect = [
            self._list_resp(),
            _response({}, 302, headers={"Location": target}),
        ]
        with patch.object(github.socket, "getaddrinfo", return_value=side_effect or []):
          with self.assertRaises(GitHubClientError):
            fetch_finding_sarif_from_artifact(
                "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
            )
        self.assertEqual(sess.get.call_count, 2)

    # NO_PROXY bypasses the proxy, so gaierror fails closed again.
    sess = MagicMock()
    sess.proxies = {
        "https": "http://proxy.corp.example:8080",
        "no_proxy": "internal.example",
    }
    sess.trust_env = False
    sess.get.side_effect = [
        self._list_resp(),
        _response({}, 302, headers={"Location": "https://blobs.internal.example/10.zip"}),
    ]
    with patch.object(
        github.socket, "getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")
    ):
      with self.assertRaises(GitHubClientError):
        fetch_finding_sarif_from_artifact(
            "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
        )
    self.assertEqual(sess.get.call_count, 2)

    # Real Session with HTTPS_PROXY env var honors NO_PROXY and tolerates gaierror otherwise.
    real_sess = requests.Session()
    adapter = _RecordingAdapter([
        (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"artifacts": [{"id": 10, "expired": False}]}).encode(),
        ),
        (302, {"Location": "https://blobs.example.com/10.zip"}, b""),
        (200, {"Content-Type": "application/zip"}, zip_bytes),
    ])
    real_sess.mount("https://", adapter)
    with patch.object(
        github.socket, "getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")
    ):
      found = fetch_finding_sarif_from_artifact(
          "o/r",
          7,
          "ghs_tok",
          "aabbcc112233",
          session=real_sess,
          env={
              "GITHUB_API_URL": "https://ghes.example.com/api/v3",
              "HTTPS_PROXY": "http://proxy.corp.example:8080",
          },
      )
    self.assertIsNotNone(found)
    real_sess.close()

    # Real Session with HTTPS_PROXY + matching NO_PROXY fails closed on gaierror.
    bypass_sess = requests.Session()
    bypass_adapter = _RecordingAdapter([
        (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"artifacts": [{"id": 10, "expired": False}]}).encode(),
        ),
        (302, {"Location": "https://blobs.internal.example/10.zip"}, b""),
    ])
    bypass_sess.mount("https://", bypass_adapter)
    with patch.object(
        github.socket, "getaddrinfo", side_effect=socket.gaierror("NXDOMAIN")
    ):
      with self.assertRaises(GitHubClientError):
        fetch_finding_sarif_from_artifact(
            "o/r",
            7,
            "ghs_tok",
            "aabbcc112233",
            session=bypass_sess,
            env={
                "GITHUB_API_URL": "https://ghes.example.com/api/v3",
                "HTTPS_PROXY": "http://proxy.corp.example:8080",
                "NO_PROXY": "internal.example",
            },
        )
    self.assertEqual(len(bypass_adapter.sent), 2)
    bypass_sess.close()

  def test_compressed_zip_size_cap_content_length_and_streaming(self):
    # Content-Length > 50 MiB is rejected before iter_content is called.
    zip_resp = _response(
        {}, 200, headers={"Content-Length": str(MAX_ARTIFACT_ZIP_BYTES + 1)}
    )
    sess = MagicMock()
    sess.get.side_effect = [self._list_resp(), zip_resp]
    with self.assertRaises(GitHubClientError):
      fetch_finding_sarif_from_artifact(
          "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
      )
    zip_resp.iter_content.assert_not_called()
    zip_resp.close.assert_called_once()

    # Chunked stream exceeding 50 MiB aborts before reading remaining chunks.
    consumed = []

    def _chunk_gen():
      for _ in range(100):
        chunk = b"x" * (1024 * 1024)
        consumed.append(len(chunk))
        yield chunk

    stream_resp = _response({}, 200, headers={})
    stream_resp.iter_content.side_effect = lambda chunk_size=None: _chunk_gen()
    sess = MagicMock()
    sess.get.side_effect = [
        self._list_resp(),
        _response({}, 302, headers={"Location": "https://10.20.0.5/big.zip"}),
        stream_resp,
    ]
    with self.assertRaises(GitHubClientError):
      fetch_finding_sarif_from_artifact(
          "o/r", 7, "ghs_tok", "aabbcc112233", session=sess
      )
    self.assertEqual(len(consumed), 51)
    stream_resp.close.assert_called_once()

    # Exact 50 MiB cap is permitted by _read_bounded_response.
    exact_resp = _response(
        {}, 200, headers={"Content-Length": str(MAX_ARTIFACT_ZIP_BYTES)}
    )
    exact_resp.iter_content.return_value = [b"a" * (1024 * 1024)] * 50
    data = github._read_bounded_response(
        exact_resp, max_bytes=MAX_ARTIFACT_ZIP_BYTES, context="exact"
    )
    self.assertEqual(len(data), MAX_ARTIFACT_ZIP_BYTES)



if __name__ == "__main__":
  unittest.main()
