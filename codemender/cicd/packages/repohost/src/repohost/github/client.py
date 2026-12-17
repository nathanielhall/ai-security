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
# Governing: docs/openspec/specs/tech/systems/security-and-trust-zones/spec.md#req-0001

"""GitHub REST API client and PR comment formatters for CodeMender.

Posting to the repo host is the CI job's responsibility (ADR-0005; RepoHost and
GitHub component specifications); cm-runner never receives a GitHub token.

Public entry points are at the top of this module; internal HTTP and Markdown
helpers follow below.
"""

import contextlib
import dataclasses
import functools
import io
import ipaddress
import logging
import os
import re
import socket
import time
from typing import Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set, Tuple
import urllib.parse
import zipfile

from codemender.sarif import SarifDocument
from repohost import rest
from repohost.formatting import (
    FINDING_TAG_RE,
    STICKY_SUMMARY_MARKER,
    VERIFY_TAG_RE,
    format_suggestion_block,
    join_blocks,
    sanitize_line,
    truncate_markdown_comment,
)
from repohost.models import (
    RepoHostAuthError,
    RepoHostError,
    RepoHostRateLimitError,
)
import requests

logger = logging.getLogger("codemender-github-actions")

GITHUB_API_URL = "https://api.github.com"
GITHUB_SERVER_URL = "https://github.com"
GITHUB_CA_BUNDLE_ENV_VARS: Tuple[str, ...] = (
    "CODEMENDER_GITHUB_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
)

# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
_MAX_ARTIFACT_FILE_BYTES = 20 * 1024 * 1024
MAX_ARTIFACT_ZIP_BYTES = 50 * 1024 * 1024  # 52,428,800 bytes compressed cap.
_ARTIFACT_STREAM_CHUNK_BYTES = 64 * 1024
_ARTIFACT_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_BLOCKED_REDIRECT_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
)
_BLOCKED_REDIRECT_V6 = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("fe80::/10"),
)
_BLOCKED_REDIRECT_HOSTNAMES = frozenset({
    "localhost",
    "metadata",
    "metadata.google.internal",
})

# GitHub rejects issue/review comment bodies longer than this.
MAX_COMMENT_BODY_CHARS = 65536

_TRUNCATION_NOTICE = (
    "\n\n---\n"
    "*⚠️ This comment was truncated because it exceeded GitHub's 65,536"
    " character limit. See the workflow run logs for the full output.*"
)
_PR_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
_REQUEST_TIMEOUT_SECONDS = 15
_POST_TIMEOUT_SECONDS = 30
_MAX_PAGES = 100


# ---------------------------------------------------------------------------
# Public Data Models & Entry Points
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ReviewResult:
  """Outcome of posting a PR review or review comment."""

  ok: bool
  url: str = ""
  status: int = 0
  comment_id: int = 0


@dataclasses.dataclass(frozen=True)
class VerifyComment:
  """An existing CodeMender verification reply comment on the PR."""

  finding_id: str
  state: str
  status: str = ""
  url: str = ""
  updated_at: str = ""
  comment_id: int = 0


class GitHubClientError(Exception):
  """Base exception for GitHub API client errors."""


class GitHubAuthError(GitHubClientError):
  """Raised when authentication with the GitHub API fails (401)."""


class GitHubRateLimitError(GitHubClientError):
  """Raised when GitHub API rate limits are exceeded (403/429)."""


def _is_non_empty_env_value(value: Any) -> bool:
  """Returns True when an environment variable value is set and non-blank."""
  if value is None:
    return False
  if isinstance(value, str):
    return bool(value.strip())
  return True


def _select_ca_bundle_with_source(
    env: Optional[Mapping[str, str]] = None,
) -> Tuple[Optional[str], Optional[Any]]:
  """Returns `(env_var_name, raw_value)` for the highest-precedence CA var."""
  environ = os.environ if env is None else env
  for var_name in GITHUB_CA_BUNDLE_ENV_VARS:
    value = environ.get(var_name)
    if _is_non_empty_env_value(value):
      return var_name, value
  return None, None


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
def resolve_server_url(
    server_url: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    tokens: Sequence[str] = (),
) -> str:
  """Resolves and validates the GitHub web server URL at call time.

  Args:
    server_url: Explicit server URL override. When provided (including empty or
      whitespace strings), it is validated fail-closed without fallback.
    env: Optional environment mapping overriding `os.environ`.
    tokens: Secret tokens to scrub from error messages.

  Returns:
    Normalized `https://` GitHub server URL without trailing slashes.

  Raises:
    RepoHostError: If an explicit or configured `GITHUB_SERVER_URL` is invalid
      or does not use `https://`.
  """
  if server_url is not None:
    return rest.validate_https_url(
        server_url, label="GitHub server URL", tokens=tokens
    )
  environ = os.environ if env is None else env
  raw_server = environ.get("GITHUB_SERVER_URL")
  if _is_non_empty_env_value(raw_server):
    return rest.validate_https_url(
        raw_server,  # type: ignore[arg-type]
        label="GitHub server URL",
        tokens=tokens,
    )
  return GITHUB_SERVER_URL


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
def resolve_api_url(
    api_url: Optional[str] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    tokens: Sequence[str] = (),
) -> str:
  """Resolves and validates the GitHub REST API base URL at call time.

  Precedence when `api_url` is `None`:
    1. `GITHUB_API_URL` if set and non-empty after trimming.
    2. Derived from `GITHUB_SERVER_URL` if set and non-empty after trimming:
       `https://api.github.com` when the normalized host is `github.com`
       (default port 443, empty path), or `<normalized_server_url>/api/v3`.
    3. Default `https://api.github.com`.

  Args:
    api_url: Explicit API base URL override. When provided (including empty or
      whitespace strings), it is validated fail-closed without fallback.
    env: Optional environment mapping overriding `os.environ`.
    tokens: Secret tokens to scrub from error messages.

  Returns:
    Normalized `https://` GitHub API base URL without trailing slashes.

  Raises:
    RepoHostError: If the explicit or resolved URL is invalid or non-HTTPS.
  """
  if api_url is not None:
    return rest.validate_https_url(
        api_url, label="GitHub API URL", tokens=tokens
    )
  environ = os.environ if env is None else env
  raw_api = environ.get("GITHUB_API_URL")
  if _is_non_empty_env_value(raw_api):
    return rest.validate_https_url(
        raw_api,  # type: ignore[arg-type]
        label="GitHub API URL",
        tokens=tokens,
    )
  raw_server = environ.get("GITHUB_SERVER_URL")
  if _is_non_empty_env_value(raw_server):
    normalized_server = rest.validate_https_url(
        raw_server,  # type: ignore[arg-type]
        label="GitHub server URL",
        tokens=tokens,
    )
    parsed = urllib.parse.urlsplit(normalized_server)
    effective_port = 443 if parsed.port is None else parsed.port
    if (
        (parsed.hostname or "").lower() == "github.com"
        and effective_port == 443
        and not parsed.path
    ):
      return GITHUB_API_URL
    return f"{normalized_server}/api/v3"
  return GITHUB_API_URL


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
def resolve_ca_bundle(
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
  """Selects the highest-precedence non-empty runner-host CA bundle env var.

  Inspects `GITHUB_CA_BUNDLE_ENV_VARS` in strict order without reading or
  modifying `NODE_EXTRA_CA_CERTS`. The raw value is returned so downstream
  validation still rejects control characters and invalid strings without
  falling through to lower-precedence variables.

  Args:
    env: Optional environment mapping overriding `os.environ`.

  Returns:
    Raw value of the first non-empty CA bundle variable, or `None` if unset.
  """
  _, value = _select_ca_bundle_with_source(env=env)
  return value


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0010
# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
def create_github_session(
    *,
    env: Optional[Mapping[str, str]] = None,
    ca_bundle: str | os.PathLike[str] | None = None,
) -> requests.Session:
  """Creates a verified `requests.Session` using runner-host CA precedence.

  When `ca_bundle` is `None`, resolves the highest-precedence non-empty entry
  from `GITHUB_CA_BUNDLE_ENV_VARS` and passes it to `rest.create_session()`
  without falling through on invalid values.

  Args:
    env: Optional environment mapping overriding `os.environ`.
    ca_bundle: Optional explicit CA bundle path override.

  Returns:
    A configured `requests.Session` appending any custom CA onto `certifi`.

  Raises:
    RepoHostError: If the selected or explicit CA bundle is invalid.
  """
  source_var: Optional[str] = None
  selected: Any = ca_bundle
  if selected is None:
    source_var, selected = _select_ca_bundle_with_source(env=env)
  try:
    return rest.create_session(ca_bundle=selected, env=env)
  except RepoHostError as error:
    if source_var is not None:
      raise RepoHostError(f"Invalid {source_var}: {error}") from error
    raise


def is_bot_comment(comment: Optional[Mapping[str, Any]]) -> bool:
  """Returns True if `comment` was authored by a GitHub bot."""
  if not isinstance(comment, Mapping):
    return False
  user = comment.get("user")
  return isinstance(user, Mapping) and user.get("type") == "Bot"


def post_or_update_sticky_comment(
    token: str,
    repo: str,
    pr_number: int,
    body: str,
    *,
    api_url: Optional[str] = None,
) -> Optional[str]:
  """Posts or updates the CodeMender PR comment.

  Configuration and validation errors (such as an invalid/non-HTTPS API URL or
  an invalid custom CA bundle) fail closed by raising `GitHubClientError`
  without retrying. Runtime HTTP and transport failures are logged and return
  `None`.

  Args:
    token: GitHub token with `pull-requests: write`.
    repo: Repository in `owner/name` form (e.g. `$GITHUB_REPOSITORY`).
    pr_number: Pull request number.
    body: Markdown body. Truncated to GitHub's limit if needed.
    api_url: Optional explicit GitHub API base URL override.

  Returns:
    The comment's HTML URL, or None if posting failed (failure is logged).

  Raises:
    GitHubClientError: If endpoint resolution or TLS CA configuration fails.
  """
  base_url = _resolve_api_url_client(api_url, token)
  with _open_github_session_client() as session:
    try:
      return _post_or_update_sticky_comment_api(
          token, repo, pr_number, body, api_url=base_url, session=session
      )
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning(
          "Failed to post CodeMender comment on PR #%d: %s",
          pr_number,
          rest.scrub(str(e), (token,)),
      )
      return None


def delete_review_comment(
    repo: str,
    comment_id: int,
    token: str,
    *,
    api_url: Optional[str] = None,
) -> bool:
  """Deletes a single PR review comment (`DELETE /repos/{repo}/pulls/comments/{comment_id}`).

  Args:
    repo: Repository in `owner/name` form.
    comment_id: Positive review comment ID to delete.
    token: GitHub token with `pull-requests: write`.
    api_url: Optional explicit GitHub API base URL override.

  Returns:
    `True` if the comment was deleted or already absent (`404`), `False` otherwise.
  """
  if not _positive_id(comment_id):
    return False
  base_url = _resolve_api_url_client(api_url, token)
  return _delete(
      f"{base_url}/repos/{repo}/pulls/comments/{comment_id}",
      token,
      f"review comment {comment_id} in {repo}",
  )


def delete_codemender_review_comments(
    repo: str,
    pr_number: int,
    token: str,
    *,
    api_url: Optional[str] = None,
) -> Optional[int]:
  """Deletes all existing bot-authored CodeMender review comments on the PR.

  Identifies bot-authored review comments carrying a finding tag
  (`<!-- codemender-finding:... -->`), a verification tag
  (`<!-- codemender-verify:... -->`), or replying to a root CodeMender review
  comment (such as a same-lines overlap note), and deletes replies before root
  comments.

  Args:
    repo: Repository in `owner/name` form.
    pr_number: Pull request number.
    token: GitHub token with `pull-requests: write`.
    api_url: Optional explicit GitHub API base URL override.

  Returns:
    Number of review comments deleted, or `None` if listing or any deletion
    failed.
  """
  base_url = _resolve_api_url_client(api_url, token)
  comments = _get_pages(
      f"{base_url}/repos/{repo}/pulls/{pr_number}/comments?per_page=100",
      token,
      f"the review comments of PR #{pr_number}",
      api_url=base_url,
  )
  if comments is None:
    return None

  root_cm_ids: Set[int] = set()
  for comment in comments:
    if not is_bot_comment(comment):
      continue
    cid = _positive_id(comment.get("id"))
    body = str(comment.get("body") or "")
    if cid and (FINDING_TAG_RE.search(body) or VERIFY_TAG_RE.search(body)):
      root_cm_ids.add(cid)

  reply_ids: List[int] = []
  root_ids: List[int] = []
  for comment in comments:
    if not is_bot_comment(comment):
      continue
    cid = _positive_id(comment.get("id"))
    if not cid:
      continue
    body = str(comment.get("body") or "")
    parent_id = _positive_id(comment.get("in_reply_to_id"))
    is_cm = bool(
        FINDING_TAG_RE.search(body)
        or VERIFY_TAG_RE.search(body)
        or (parent_id and parent_id in root_cm_ids)
    )
    if not is_cm:
      continue
    if parent_id:
      reply_ids.append(cid)
    else:
      root_ids.append(cid)

  deleted = 0
  all_ok = True
  for cid in (*reply_ids, *root_ids):
    if delete_review_comment(repo, cid, token, api_url=base_url):
      deleted += 1
    else:
      all_ok = False
  return deleted if all_ok else None


def get_pr_diff_line_ranges(
    repo: str,
    pr_number: int,
    token: str,
    *,
    api_url: Optional[str] = None,
) -> Optional[Dict[str, Set[int]]]:
  """Maps each file in the PR diff to the set of 1-based RIGHT-side line numbers.

  Args:
    repo: Repository in `owner/name` form.
    pr_number: Pull request number.
    token: GitHub token with `pull-requests: read`.
    api_url: Optional explicit GitHub API base URL override.

  Returns:
    Mapping of repo-relative file path to 1-based RIGHT-side line numbers in the
    PR diff hunks, or `None` if the API request failed.
  """
  base_url = _resolve_api_url_client(api_url, token)
  files = _get_pages(
      f"{base_url}/repos/{repo}/pulls/{pr_number}/files?per_page=100",
      token,
      f"the files of PR #{pr_number}",
      api_url=base_url,
  )
  if files is None:
    return None
  ranges: Dict[str, Set[int]] = {}
  for entry in files:
    if not isinstance(entry, dict) or not entry.get("filename"):
      continue
    lines: Set[int] = ranges.setdefault(str(entry["filename"]), set())
    for line in str(entry.get("patch") or "").splitlines():
      match = _PR_HUNK_HEADER_RE.match(line)
      if not match:
        continue
      start = int(match.group(1))
      count = int(match.group(2)) if match.group(2) is not None else 1
      if count > 0:
        lines.update(range(start, start + count))
  return ranges


def create_review_with_suggestions(
    repo: str,
    pr_number: int,
    token: str,
    head_sha: str,
    hunks: Sequence[Any],
    header: str,
    tag: str,
    *,
    notes: Sequence[str] = (),
    api_url: Optional[str] = None,
) -> ReviewResult:
  """Posts a fix as a PR review containing one-click suggestion comments.

  Args:
    repo: Repository in `owner/name` form.
    pr_number: Pull request number.
    token: GitHub token with `pull-requests: write`.
    head_sha: PR head commit SHA (`commit_id`).
    hunks: Sequence of `SuggestionHunk` objects to render as suggestion blocks.
    header: Finding summary header line.
    tag: Hidden HTML finding marker (`finding_tag(finding_id)`).
    notes: Optional note lines to include above each suggestion block.

  Returns:
    `ReviewResult` with the review URL, HTTP status, and first review comment ID.
  """
  hunks = list(hunks or ())
  if not hunks:
    return ReviewResult(ok=False)

  note_lines = [
      sanitize_line(note_text)
      for note_text in (notes or ())
      if sanitize_line(note_text)
  ]
  comments: List[Dict[str, Any]] = []
  for number, hunk in enumerate(hunks, start=1):
    paragraphs: List[str] = []
    if len(hunks) > 1:
      everything = "both parts" if len(hunks) == 2 else f"all {len(hunks)} parts"
      paragraphs.append(
          f"Part {number} of {len(hunks)}. To commit {everything} at once,"
          " click *Add suggestion to batch* on each part, then *Commit"
          " suggestions*."
      )
    paragraphs.extend(note_lines)
    replacement_lines = getattr(hunk, "replacement_lines", None)
    if replacement_lines is not None:
      replacement_text = "\n".join(replacement_lines)
    else:
      replacement_text = getattr(hunk, "replacement", "").rstrip("\n")
    paragraphs.append(format_suggestion_block(replacement_text))

    body = join_blocks(tag, header, paragraphs)
    if len(body) > MAX_COMMENT_BODY_CHARS:
      return ReviewResult(ok=False)

    comment: Dict[str, Any] = {
        "path": hunk.path,
        "line": hunk.end_line,
        "side": "RIGHT",
        "body": body,
    }
    if hunk.start_line < hunk.end_line:
      comment["start_line"] = hunk.start_line
      comment["start_side"] = "RIGHT"
    comments.append(comment)

  payload: Dict[str, Any] = {
      "event": "COMMENT",
      "body": "",
      "comments": comments,
  }
  if head_sha:
    payload["commit_id"] = head_sha

  base_url = _resolve_api_url_client(api_url, token)
  result, response = _post(
      f"{base_url}/repos/{repo}/pulls/{pr_number}/reviews",
      token,
      payload,
      f"a review of {len(hunks)} suggestion(s) on PR #{pr_number}",
  )
  if not result.ok:
    return result
  review_id = _positive_id(response.get("id"))
  return dataclasses.replace(
      result,
      comment_id=_first_review_comment_id(
          repo, pr_number, token, review_id, api_url=base_url
      ),
  )


def post_patch_comment(
    repo: str,
    pr_number: int,
    token: str,
    head_sha: str,
    path: str,
    line: int,
    body: str,
    *,
    api_url: Optional[str] = None,
) -> ReviewResult:
  """Posts a fallback patch comment on `path:line`, falling back to file-level on 422.

  Args:
    repo: Repository in `owner/name` form.
    pr_number: Pull request number.
    token: GitHub token with `pull-requests: write`.
    head_sha: PR head commit SHA (`commit_id`).
    path: Repo-relative file path to attach the review comment to.
    line: 1-based RIGHT-side line number (or `<= 0` to post directly on the file).
    body: Markdown comment body.
    api_url: Optional explicit GitHub API base URL override.

  Returns:
    `ReviewResult` with the posted comment's URL, status, and comment ID.
  """
  base_url = _resolve_api_url_client(api_url, token)
  url = f"{base_url}/repos/{repo}/pulls/{pr_number}/comments"
  base: Dict[str, Any] = {"body": truncate_comment_body(body), "path": path}
  if head_sha:
    base["commit_id"] = head_sha
  if line > 0:
    result, response = _post(
        url,
        token,
        {**base, "line": line, "side": "RIGHT"},
        f"a patch comment on {path}:{line} of PR #{pr_number}",
    )
    if result.ok or result.status != 422:
      return _with_comment_id(result, response)
  result, response = _post(
      url,
      token,
      {**base, "subject_type": "file"},
      f"a file-level patch comment on {path} of PR #{pr_number}",
  )
  return _with_comment_id(result, response)


def reply_to_comment(
    repo: str,
    pr_number: int,
    token: str,
    comment_id: int,
    body: str,
    *,
    api_url: Optional[str] = None,
) -> ReviewResult:
  """Replies to a review comment thread.

  Args:
    repo: Repository in `owner/name` form.
    pr_number: Pull request number.
    token: GitHub token with `pull-requests: write`.
    comment_id: ID of the top-level review comment to reply to.
    body: Markdown reply body.
    api_url: Optional explicit GitHub API base URL override.

  Returns:
    `ReviewResult` indicating whether the reply succeeded.
  """
  if not _positive_id(comment_id):
    return ReviewResult(ok=False)
  base_url = _resolve_api_url_client(api_url, token)
  result, response = _post(
      f"{base_url}/repos/{repo}/pulls/{pr_number}/comments/{comment_id}/replies",
      token,
      {"body": truncate_comment_body(body)},
      f"a reply to review comment {comment_id} on PR #{pr_number}",
  )
  return _with_comment_id(result, response)


def update_review_comment(
    repo: str,
    comment_id: int,
    token: str,
    body: str,
    *,
    api_url: Optional[str] = None,
) -> ReviewResult:
  """Updates an existing PR review comment in place (`PATCH`)."""
  if not _positive_id(comment_id):
    return ReviewResult(ok=False)
  base_url = _resolve_api_url_client(api_url, token)
  result, response = _post(
      f"{base_url}/repos/{repo}/pulls/comments/{comment_id}",
      token,
      {"body": truncate_comment_body(body)},
      f"an update to review comment {comment_id}",
      method="PATCH",
  )
  return _with_comment_id(result, response)


def react_to_review_comment(
    repo: str,
    comment_id: int,
    token: str,
    content: str = "eyes",
    *,
    api_url: Optional[str] = None,
) -> bool:
  """Adds a reaction (default: `eyes`) to a PR review comment."""
  if not _positive_id(comment_id):
    return False
  base_url = _resolve_api_url_client(api_url, token)
  result, _ = _post(
      f"{base_url}/repos/{repo}/pulls/comments/{comment_id}/reactions",
      token,
      {"content": content},
      f"a {content!r} reaction to review comment {comment_id}",
  )
  return result.ok


def get_review_comment(
    repo: str,
    comment_id: int,
    token: str,
    *,
    api_url: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
  """Fetches a single PR review comment by ID, or `None` if unavailable."""
  if not _positive_id(comment_id):
    return None
  base_url = _resolve_api_url_client(api_url, token)
  data = _get_object(
      f"{base_url}/repos/{repo}/pulls/comments/{comment_id}",
      token,
      f"review comment {comment_id}",
  )
  return data if isinstance(data, dict) else None


def list_verify_comments(
    repo: str,
    pr_number: int,
    token: str,
    *,
    api_url: Optional[str] = None,
) -> Optional[List[VerifyComment]]:
  """Lists existing bot verification comments on the PR."""
  base_url = _resolve_api_url_client(api_url, token)
  comments = _get_pages(
      f"{base_url}/repos/{repo}/pulls/{pr_number}/comments?per_page=100",
      token,
      f"the review comments of PR #{pr_number}",
      api_url=base_url,
  )
  if comments is None:
    return None
  found: List[VerifyComment] = []
  for comment in comments:
    if not is_bot_comment(comment):
      continue
    body = str(comment.get("body") or "")
    match = VERIFY_TAG_RE.search(body)
    if not match:
      continue
    found.append(
        VerifyComment(
            finding_id=match.group(2),
            state=match.group(1),
            status=match.group(3) or "",
            url=str(comment.get("html_url") or ""),
            updated_at=str(
                comment.get("updated_at") or comment.get("created_at") or ""
            ),
            comment_id=_positive_id(comment.get("id")),
        )
    )
  return found


def has_other_active_verify_runs(
    repo: str,
    token: str,
    current_run_id: str,
    *,
    api_url: Optional[str] = None,
) -> bool:
  """Returns True if another `pull_request_review_comment` workflow run is active."""
  base_url = _resolve_api_url_client(api_url, token)
  data = _get_object(
      f"{base_url}/repos/{repo}/actions/runs"
      "?event=pull_request_review_comment&per_page=20",
      token,
      f"active verify workflow runs for {repo}",
  )
  runs = (data or {}).get("workflow_runs") if isinstance(data, dict) else None
  if not isinstance(runs, list):
    return True
  return any(
      isinstance(r, dict)
      and str(r.get("id") or "") != str(current_run_id or "")
      and r.get("status")
      in ("in_progress", "queued", "waiting", "pending", "requested")
      for r in runs
  )


def get_sticky_comment_body(
    repo: str,
    pr_number: int,
    token: str,
    *,
    api_url: Optional[str] = None,
) -> str:
  """Returns the body of CodeMender's sticky summary comment on the PR, or ''."""
  base_url = _resolve_api_url_client(api_url, token)
  comments = _get_pages(
      f"{base_url}/repos/{repo}/issues/{pr_number}/comments?per_page=100",
      token,
      f"the issue comments of PR #{pr_number}",
      api_url=base_url,
  )
  for comment in comments or ():
    if is_bot_comment(comment) and STICKY_SUMMARY_MARKER in str(
        comment.get("body") or ""
    ):
      return str(comment.get("body") or "")
  return ""


def _check_client_response(
    resp: requests.Response,
    context: str,
    tokens: Sequence[str] = (),
) -> None:
  safe_context = rest.scrub(context, tokens)
  safe_text = rest.scrub(resp.text or "", tokens)
  if resp.status_code == 401:
    raise GitHubAuthError(
        f"GitHub API authentication failed for {safe_context}: {safe_text}"
    )
  if rest.is_rate_limit(resp):
    raise GitHubRateLimitError(
        f"GitHub API rate limit exceeded for {safe_context}: {safe_text}"
    )
  if resp.status_code == 404:
    return
  if 300 <= resp.status_code < 400:
    raise GitHubClientError(
        f"GitHub API unexpected redirect ({resp.status_code}) for "
        f"{safe_context}: {safe_text}"
    )
  if resp.status_code >= 400:
    raise GitHubClientError(
        f"GitHub API error {resp.status_code} for {safe_context}: {safe_text}"
    )


def _fetch_finding_sarif_with_session(
    sess: Any,
    repo: str,
    pr_number: int,
    token: str,
    finding_id: str,
    *,
    api_url: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[Dict[str, Any]]:
  base_url = _resolve_api_url_client(api_url, token, env=env)
  headers = _headers(token)
  url = (
      f"{base_url}/repos/{repo}/actions/artifacts"
      f"?name=codemender-report-pr-{pr_number}&per_page=30"
  )
  try:
    resp = sess.get(
        url,
        headers=headers,
        timeout=_REQUEST_TIMEOUT_SECONDS,
        allow_redirects=False,
    )
  except requests.RequestException as e:
    raise GitHubClientError(
        f"Failed to query GitHub Actions artifacts for PR #{pr_number}: "
        f"{rest.scrub(str(e), (token,))}"
    ) from e

  _check_client_response(
      resp, f"artifacts for PR #{pr_number}", tokens=(token,)
  )
  if resp.status_code == 404:
    return None

  try:
    data = resp.json()
  except Exception as e:  # pylint: disable=broad-exception-caught
    logger.warning(
        "Invalid JSON response querying artifacts for PR #%d: %s",
        pr_number,
        rest.scrub(str(e), (token,)),
    )
    return None

  artifacts = data.get("artifacts") if isinstance(data, dict) else None
  if not isinstance(artifacts, list):
    return None

  candidates = [
      a
      for a in artifacts
      if isinstance(a, dict)
      and not a.get("expired")
      and _positive_id(a.get("id"))
  ]
  candidates.sort(key=lambda a: int(a["id"]), reverse=True)

  for artifact in candidates:
    art_id = artifact["id"]
    zip_url = f"{base_url}/repos/{repo}/actions/artifacts/{art_id}/zip"
    zip_bytes = _download_artifact_zip(
        sess, zip_url, headers, art_id, token=token, env=env
    )
    if not zip_bytes:
      continue

    try:
      with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        sarif_names = sorted(
            (n for n in zf.namelist() if n.endswith(".sarif")),
            key=lambda n: (0 if n.startswith("findings/") else 1, n),
        )
        for name in sarif_names:
          info = zf.getinfo(name)
          if info.file_size > _MAX_ARTIFACT_FILE_BYTES:
            continue
          doc = SarifDocument.from_json(
              zf.read(name).decode("utf-8", errors="replace")
          )
          for finding in doc.to_findings():
            if finding.finding_id == finding_id and finding.document:
              return finding.document
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning("Could not read artifact %s zip: %s", art_id, e)
  return None


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0010
def fetch_finding_sarif_from_artifact(
    repo: str,
    pr_number: int,
    token: str,
    finding_id: str,
    *,
    api_url: Optional[str] = None,
    session: Optional[requests.Session] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[Dict[str, Any]]:
  """Downloads the PR's scan artifact and returns 1-result SARIF for finding."""
  base_url = _resolve_api_url_client(api_url, token, env=env)
  with _open_github_session_client(session, env=env) as s:
    return _fetch_finding_sarif_with_session(
        s, repo, pr_number, token, finding_id, api_url=base_url, env=env
    )


def truncate_comment_body(body: str, reserved: int = 0) -> str:
  """Trims a comment body to GitHub's maximum length, appending a notice.

  Runner output is untrusted and unbounded, so every body is passed through
  here before posting. Truncation happens on a line boundary and any code
  fence left open by the cut is closed so the rest of the comment renders.

  Args:
    body: Markdown comment body to truncate if needed.
    reserved: Characters to reserve for outer prefixes (such as a sticky marker).

  Returns:
    Truncated Markdown body within `MAX_COMMENT_BODY_CHARS - reserved`.
  """
  return truncate_markdown_comment(
      body,
      maximum_characters=MAX_COMMENT_BODY_CHARS - reserved,
      truncation_notice=_TRUNCATION_NOTICE,
      close_details=False,
  )


# ---------------------------------------------------------------------------
# Internal HTTP & Formatting Helpers
# ---------------------------------------------------------------------------


def retry_on_exception(
    max_tries: int = 3,
    initial_delay: float = 2.0,
    backoff_factor: float = 2.0,
    *,
    non_retryable: Tuple[type[BaseException], ...] = (),
) -> Callable:
  """Retries a function with exponential backoff when an exception occurs."""

  def decorator(func: Callable) -> Callable:
    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
      delay = initial_delay
      for attempt in range(1, max_tries + 1):
        try:
          return func(*args, **kwargs)
        except Exception as e:  # pylint: disable=broad-exception-caught
          if (non_retryable and isinstance(e, non_retryable)) or (
              attempt == max_tries
          ):
            raise
          logger.warning(
              "Attempt %d failed for %s: %s. Retrying in %s seconds...",
              attempt,
              func.__name__,
              e,
              delay,
          )
          time.sleep(delay)
          delay *= backoff_factor

    return wrapper

  return decorator


class _RetryableHTTPError(Exception):

  def __init__(self, status: int, message: str):
    super().__init__(f"HTTP {status}: {message}")
    self.status = status


def _map_repo_host_error(error: RepoHostError) -> GitHubClientError:
  if isinstance(error, RepoHostAuthError):
    return GitHubAuthError(str(error))
  if isinstance(error, RepoHostRateLimitError):
    return GitHubRateLimitError(str(error))
  return GitHubClientError(str(error))


def _resolve_api_url_client(
    api_url: Optional[str],
    token: str,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> str:
  try:
    return resolve_api_url(api_url, env=env, tokens=(token,))
  except RepoHostError as error:
    raise _map_repo_host_error(error) from error


@contextlib.contextmanager
def _open_github_session_client(
    session: Optional[requests.Session] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> Iterator[requests.Session]:
  if session is not None:
    yield session
    return
  try:
    created = create_github_session(env=env)
  except RepoHostError as error:
    raise _map_repo_host_error(error) from error
  with created as managed:
    yield managed


def _has_control_chars(value: str) -> bool:
  return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _get_header(resp: Any, name: str) -> Optional[str]:
  headers = getattr(resp, "headers", None)
  if not isinstance(headers, Mapping):
    return None
  target = name.lower()
  for key, value in headers.items():
    if str(key).lower() == target and value is not None:
      return str(value)
  return None


def _strip_query_for_error(url: str, tokens: Sequence[str] = ()) -> str:
  """Redacts tokens, userinfo, query strings, and fragments for error logs."""
  try:
    parsed = urllib.parse.urlsplit(url)
  except ValueError:
    return rest.scrub(url.split("?", 1)[0].split("#", 1)[0], tokens)
  netloc = parsed.netloc
  if "@" in netloc:
    netloc = f"[REDACTED]@{netloc.rsplit('@', 1)[1]}"
  redacted = urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, "", ""))
  return rest.scrub(redacted, tokens)


def _is_blocked_redirect_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> bool:
  if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
    ip = ip.ipv4_mapped
  if isinstance(ip, ipaddress.IPv4Address):
    return any(ip in network for network in _BLOCKED_REDIRECT_V4)
  return any(ip in network for network in _BLOCKED_REDIRECT_V6)


def _proxy_applies(
    sess: Any,
    target_url: str,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> bool:
  """Returns True if an HTTP/HTTPS proxy applies to `target_url` on `sess`."""
  sess_proxies_raw = getattr(sess, "proxies", None)
  sess_proxies: Dict[str, str] = (
      {
          str(k): str(v)
          for k, v in sess_proxies_raw.items()
          if v is not None and str(v).strip()
      }
      if isinstance(sess_proxies_raw, Mapping)
      else {}
  )
  trust_env = getattr(sess, "trust_env", None)
  if trust_env is not True and trust_env is not False:
    # Real requests.Session sets trust_env to a bool (default True).
    # Avoid treating MagicMock attributes as trust_env=True.
    trust_env = False

  no_proxy = sess_proxies.get("no_proxy") or sess_proxies.get("NO_PROXY")
  merged: Dict[str, str] = {}
  if trust_env:
    if env is None:
      merged.update(
          requests.utils.get_environ_proxies(target_url, no_proxy=no_proxy)
      )
    else:
      env_no_proxy = no_proxy or env.get("no_proxy") or env.get("NO_PROXY")
      bypassed = bool(
          env_no_proxy
          and requests.utils.should_bypass_proxies(
              target_url, no_proxy=env_no_proxy
          )
      )
      if not bypassed:
        for scheme in ("https", "http", "all"):
          proxy_val = (
              env.get(f"{scheme}_proxy")
              or env.get(f"{scheme.upper()}_PROXY")
              or ""
          ).strip()
          if proxy_val:
            merged[scheme] = proxy_val

  merged.update(sess_proxies)
  effective_no_proxy = no_proxy
  if not effective_no_proxy and trust_env:
    environ = os.environ if env is None else env
    effective_no_proxy = environ.get("no_proxy") or environ.get("NO_PROXY")
  if effective_no_proxy and requests.utils.should_bypass_proxies(
      target_url, no_proxy=effective_no_proxy
  ):
    return False
  selected = requests.utils.select_proxy(target_url, merged)
  return bool(selected and str(selected).strip())


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
def _validate_artifact_redirect_url(
    location: Optional[str],
    *,
    sess: Any,
    art_id: Any,
    tokens: Sequence[str] = (),
    env: Optional[Mapping[str, str]] = None,
) -> str:
  """Validates a single-hop artifact redirect URL and guards against SSRF."""
  if not isinstance(location, str):
    raise GitHubClientError(
        f"Artifact {art_id} redirect is missing a valid Location header"
    )
  if _has_control_chars(location):
    raise GitHubClientError(
        f"Artifact {art_id} redirect URL must not contain control characters"
    )
  trimmed = location.strip()
  if not trimmed:
    raise GitHubClientError(
        f"Artifact {art_id} redirect is missing a valid Location header"
    )
  if any(ch.isspace() for ch in trimmed):
    raise GitHubClientError(
        f"Artifact {art_id} redirect URL must not contain whitespace"
    )
  if "\\" in trimmed:
    raise GitHubClientError(
        f"Artifact {art_id} redirect URL must not contain backslashes"
    )
  if "#" in trimmed:
    raise GitHubClientError(
        f"Artifact {art_id} redirect URL must not contain a fragment"
    )
  safe_target = _strip_query_for_error(trimmed, tokens)
  if not trimmed.lower().startswith("https://"):
    raise GitHubClientError(
        f"Refusing artifact {art_id} redirect without https:// scheme: "
        f"{safe_target}"
    )
  try:
    parsed = urllib.parse.urlsplit(trimmed)
  except ValueError as error:
    raise GitHubClientError(
        f"Invalid artifact {art_id} redirect URL: "
        f"{rest.scrub(str(error), tokens)}"
    ) from error
  # Reuse rest.validate_https_url on origin + path while keeping the signed
  # query string intact and omitted from any error messages.
  base_part = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
  try:
    rest.validate_https_url(
        base_part, label=f"artifact {art_id} redirect URL", tokens=tokens
    )
  except RepoHostError as error:
    raise GitHubClientError(str(error)) from error

  hostname = parsed.hostname or ""
  if "%" in hostname:
    raise GitHubClientError(
        f"Refusing artifact {art_id} redirect URL with IPv6 zone identifier: "
        f"{safe_target}"
    )
  host_label = hostname.lower().rstrip(".")
  if (
      not host_label
      or host_label in _BLOCKED_REDIRECT_HOSTNAMES
      or host_label.endswith(".localhost")
  ):
    raise GitHubClientError(
        f"Refusing artifact {art_id} redirect to blocked host {hostname!r}"
    )
  try:
    literal_ip = ipaddress.ip_address(hostname)
  except ValueError:
    port = parsed.port or 443
    try:
      addrinfos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
      if _proxy_applies(sess, trimmed, env=env):
        return trimmed
      raise GitHubClientError(
          f"Failed to resolve artifact {art_id} redirect host {hostname!r}: "
          f"{rest.scrub(str(error), tokens)}"
      ) from error
    except OSError as error:
      raise GitHubClientError(
          f"Failed to resolve artifact {art_id} redirect host {hostname!r}: "
          f"{rest.scrub(str(error), tokens)}"
      ) from error
    if not addrinfos:
      raise GitHubClientError(
          f"Artifact {art_id} redirect host {hostname!r} resolved to no"
          " addresses"
      )
    for info in addrinfos:
      raw_ip = str(info[4][0]).split("%", 1)[0]
      try:
        resolved_ip = ipaddress.ip_address(raw_ip)
      except ValueError as error:
        raise GitHubClientError(
            f"Artifact {art_id} redirect host {hostname!r} returned an invalid"
            f" address: {raw_ip!r}"
        ) from error
      if _is_blocked_redirect_ip(resolved_ip):
        raise GitHubClientError(
            f"Refusing artifact {art_id} redirect to blocked address for host "
            f"{hostname!r}"
        )
    return trimmed

  if _is_blocked_redirect_ip(literal_ip):
    raise GitHubClientError(
        f"Refusing artifact {art_id} redirect to blocked address {hostname!r}"
    )
  return trimmed


def _strip_redirect_credentials(
    req: requests.PreparedRequest,
) -> requests.PreparedRequest:
  """Removes Authorization and Cookie headers from a prepared redirect hop.

  Passed as `auth=` on the redirect `sess.get()` call so `requests` skips
  `get_netrc_auth()`, overrides `session.auth`, and runs after
  `prepare_headers()` and `prepare_cookies()` (dropping any `Set-Cookie`
  stored from the initial `3xx` response or pre-existing session headers).
  """
  req.headers.pop("Authorization", None)
  req.headers.pop("Cookie", None)
  return req


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
def _read_bounded_response(
    resp: Any,
    *,
    max_bytes: int,
    context: str,
    tokens: Sequence[str] = (),
) -> bytes:
  """Streams a response body up to `max_bytes`, aborting on overflow."""
  safe_context = rest.scrub(context, tokens)
  raw_length = _get_header(resp, "Content-Length")
  if raw_length is not None:
    try:
      declared_length = int(raw_length.strip())
    except ValueError:
      declared_length = -1
    if declared_length > max_bytes:
      raise GitHubClientError(
          f"Download exceeded maximum allowed size of {max_bytes} bytes for "
          f"{safe_context} (Content-Length: {declared_length})"
      )

  chunks: List[bytes] = []
  total = 0
  for chunk in resp.iter_content(chunk_size=_ARTIFACT_STREAM_CHUNK_BYTES):
    if not chunk:
      continue
    if total + len(chunk) > max_bytes:
      raise GitHubClientError(
          f"Download exceeded maximum allowed size of {max_bytes} bytes for "
          f"{safe_context}"
      )
    chunks.append(chunk)
    total += len(chunk)
  return b"".join(chunks)


def _close_response(resp: Any) -> None:
  close_fn = getattr(resp, "close", None)
  if callable(close_fn):
    close_fn()


# Governing: docs/openspec/specs/tech/components/github/spec.md#req-0009
def _download_artifact_zip(
    sess: Any,
    zip_url: str,
    headers: Mapping[str, str],
    art_id: Any,
    *,
    token: str,
    env: Optional[Mapping[str, str]] = None,
) -> Optional[bytes]:
  """Downloads an artifact ZIP with at most one validated HTTPS redirect hop."""
  tokens = (token,)
  context = f"artifact {art_id} zip"
  try:
    resp = sess.get(
        zip_url,
        headers=headers,
        timeout=_REQUEST_TIMEOUT_SECONDS,
        allow_redirects=False,
        stream=True,
    )
  except requests.RequestException as e:
    logger.warning(
        "Failed to download artifact %s: %s", art_id, rest.scrub(str(e), tokens)
    )
    return None

  target_url: Optional[str] = None
  try:
    if resp.status_code in _ARTIFACT_REDIRECT_STATUSES:
      location = _get_header(resp, "Location")
      target_url = _validate_artifact_redirect_url(
          location, sess=sess, art_id=art_id, tokens=tokens, env=env
      )
    elif 300 <= resp.status_code < 400:
      raise GitHubClientError(
          f"GitHub API unexpected redirect ({resp.status_code}) for {context}"
      )
    elif resp.status_code == 404:
      return None
    else:
      _check_client_response(resp, context, tokens=tokens)
      return _read_bounded_response(
          resp,
          max_bytes=MAX_ARTIFACT_ZIP_BYTES,
          context=context,
          tokens=tokens,
      )
  finally:
    _close_response(resp)

  try:
    hop_resp = sess.get(
        target_url,
        headers={},
        auth=_strip_redirect_credentials,
        timeout=_REQUEST_TIMEOUT_SECONDS,
        allow_redirects=False,
        stream=True,
    )
  except requests.RequestException as e:
    logger.warning(
        "Failed to download redirected artifact %s from %s: %s",
        art_id,
        _strip_query_for_error(target_url, tokens),
        rest.scrub(str(e), tokens),
    )
    return None

  try:
    if 300 <= hop_resp.status_code < 400:
      raise GitHubClientError(
          f"Refusing to follow chained redirect ({hop_resp.status_code}) for "
          f"{context}"
      )
    if hop_resp.status_code == 404:
      return None
    _check_client_response(hop_resp, context, tokens=tokens)
    return _read_bounded_response(
        hop_resp,
        max_bytes=MAX_ARTIFACT_ZIP_BYTES,
        context=context,
        tokens=tokens,
    )
  finally:
    _close_response(hop_resp)


def _headers(token: str) -> Dict[str, str]:
  return {
      "Authorization": f"Bearer {token}",
      "Accept": "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
  }


def _raise_if_retryable(resp: Any, tokens: Sequence[str] = ()) -> None:
  status = resp.status_code
  text = rest.scrub(str(getattr(resp, "text", "")), tokens)
  if status >= 500 or rest.is_rate_limit(resp):
    raise _RetryableHTTPError(status, text[:300])


@retry_on_exception(
    max_tries=3,
    initial_delay=3,
    backoff_factor=2,
    non_retryable=(GitHubClientError,),
)
def _post_with_retries(
    url: str,
    token: str,
    payload: Dict[str, Any],
    method: str = "POST",
    *,
    session: Optional[requests.Session] = None,
) -> Any:
  with _open_github_session_client(session) as active:
    fn = active.patch if method == "PATCH" else active.post
    resp = fn(
        url,
        headers=_headers(token),
        json=payload,
        timeout=_POST_TIMEOUT_SECONDS,
        allow_redirects=False,
    )
  _raise_if_retryable(resp, (token,))
  return resp


def _post(
    url: str,
    token: str,
    payload: Dict[str, Any],
    what: str,
    method: str = "POST",
) -> Tuple[ReviewResult, Dict[str, Any]]:
  with _open_github_session_client() as session:
    try:
      resp = _post_with_retries(
          url, token, payload, method=method, session=session
      )
    except _RetryableHTTPError as e:
      logger.warning("Failed to post %s: %s", what, rest.scrub(str(e), (token,)))
      return ReviewResult(ok=False, status=e.status), {}
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning("Failed to post %s: %s", what, rest.scrub(str(e), (token,)))
      return ReviewResult(ok=False), {}
  status = resp.status_code
  if not 200 <= status < 300:
    logger.warning("Failed to post %s: HTTP %d", what, status)
    return ReviewResult(ok=False, status=status), {}
  try:
    data = resp.json()
  except Exception:  # pylint: disable=broad-exception-caught
    data = {}
  if not isinstance(data, dict):
    data = {}
  return ReviewResult(ok=True, url=str(data.get("html_url") or ""), status=status), data


@retry_on_exception(
    max_tries=3,
    initial_delay=2,
    backoff_factor=2,
    non_retryable=(GitHubClientError,),
)
def _get_with_retries(
    url: str, token: str, session: Optional[requests.Session] = None
) -> Any:
  with _open_github_session_client(session) as active:
    resp = active.get(
        url,
        headers=_headers(token),
        timeout=_REQUEST_TIMEOUT_SECONDS,
        allow_redirects=False,
    )
  _raise_if_retryable(resp, (token,))
  return resp


def _get_object(
    url: str,
    token: str,
    what: str,
    session: Optional[requests.Session] = None,
) -> Optional[Any]:
  with _open_github_session_client(session) as active:
    try:
      resp = _get_with_retries(url, token, session=active)
      return resp.json() if 200 <= resp.status_code < 300 else None
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning("Failed to get %s: %s", what, rest.scrub(str(e), (token,)))
      return None


def _get_bytes(
    url: str,
    token: str,
    what: str,
    session: Optional[requests.Session] = None,
) -> Optional[bytes]:
  with _open_github_session_client(session) as active:
    try:
      resp = _get_with_retries(url, token, session=active)
      return bytes(resp.content) if 200 <= resp.status_code < 300 else None
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning(
          "Failed to download %s: %s", what, rest.scrub(str(e), (token,))
      )
      return None


@retry_on_exception(
    max_tries=3,
    initial_delay=2,
    backoff_factor=2,
    non_retryable=(GitHubClientError,),
)
def _get_pages_with_retries(
    url: str,
    token: str,
    *,
    api_url: Optional[str] = None,
    what: str = "paginated GitHub endpoint",
    session: Optional[requests.Session] = None,
) -> List[Dict[str, Any]]:
  base_url = _resolve_api_url_client(api_url, token)
  with _open_github_session_client(session) as active:
    try:
      return rest.get_pages(
          active,
          url,
          what,
          api_url=base_url,
          headers=_headers(token),
          tokens=(token,),
          host_name="GitHub",
          max_pages=_MAX_PAGES,
      )
    except RepoHostRateLimitError as e:
      raise _RetryableHTTPError(429, str(e)[:300]) from e
    except RepoHostError as e:
      if isinstance(e.__cause__, requests.RequestException) or (
          "GitHub API error 5" in str(e)
      ):
        raise
      raise _map_repo_host_error(e) from e


def _get_pages(
    url: str,
    token: str,
    what: str,
    *,
    api_url: Optional[str] = None,
) -> Optional[List[Dict[str, Any]]]:
  base_url = _resolve_api_url_client(api_url, token)
  with _open_github_session_client() as session:
    try:
      return _get_pages_with_retries(
          url, token, api_url=base_url, what=what, session=session
      )
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning("Failed to get %s: %s", what, rest.scrub(str(e), (token,)))
      return None


@retry_on_exception(
    max_tries=3,
    initial_delay=3,
    backoff_factor=2,
    non_retryable=(GitHubClientError,),
)
def _post_or_update_sticky_comment_api(
    token: str,
    repo: str,
    pr_number: int,
    body: str,
    *,
    api_url: Optional[str] = None,
    session: Optional[requests.Session] = None,
) -> Optional[str]:
  base_url = _resolve_api_url_client(api_url, token)
  marked_body = f"{STICKY_SUMMARY_MARKER}\n" + truncate_comment_body(
      body, reserved=len(STICKY_SUMMARY_MARKER) + 1
  )
  with _open_github_session_client(session) as active:
    try:
      existing_id = _find_sticky_comment_id(
          active, token, repo, pr_number, api_url=base_url
      )
    except RepoHostRateLimitError as e:
      raise _RetryableHTTPError(429, str(e)[:300]) from e
    except RepoHostError as e:
      if isinstance(e.__cause__, requests.RequestException) or (
          "GitHub API error 5" in str(e)
      ):
        raise
      raise _map_repo_host_error(e) from e

    if existing_id is not None:
      context = f"updating sticky comment {existing_id} on PR #{pr_number}"
      resp = active.patch(
          f"{base_url}/repos/{repo}/issues/comments/{existing_id}",
          headers=_headers(token),
          json={"body": marked_body},
          timeout=_REQUEST_TIMEOUT_SECONDS,
          allow_redirects=False,
      )
    else:
      context = f"creating sticky comment on PR #{pr_number}"
      resp = active.post(
          f"{base_url}/repos/{repo}/issues/{pr_number}/comments",
          headers=_headers(token),
          json={"body": marked_body},
          timeout=_REQUEST_TIMEOUT_SECONDS,
          allow_redirects=False,
      )
  _raise_if_retryable(resp, (token,))
  try:
    rest.check_response(resp, context, (token,), host_name="GitHub")
    data = rest.parse_json(resp, context, (token,))
  except RepoHostError as e:
    raise _map_repo_host_error(e) from e
  return data.get("html_url") if isinstance(data, dict) else None


def _find_sticky_comment_id(
    session: requests.Session,
    token: str,
    repo: str,
    pr_number: int,
    *,
    api_url: Optional[str] = None,
) -> Optional[int]:
  base_url = _resolve_api_url_client(api_url, token)
  url = f"{base_url}/repos/{repo}/issues/{pr_number}/comments?per_page=100"
  comments = rest.get_pages(
      session,
      url,
      f"the issue comments of PR #{pr_number}",
      api_url=base_url,
      headers=_headers(token),
      tokens=(token,),
      host_name="GitHub",
      max_pages=_MAX_PAGES,
  )
  for comment in comments:
    if is_bot_comment(comment) and STICKY_SUMMARY_MARKER in (
        comment.get("body") or ""
    ):
      return comment.get("id")
  return None


def _first_review_comment_id(
    repo: str,
    pr_number: int,
    token: str,
    review_id: int,
    *,
    api_url: Optional[str] = None,
) -> int:
  if not review_id:
    return 0
  base_url = _resolve_api_url_client(api_url, token)
  comments = _get_pages(
      f"{base_url}/repos/{repo}/pulls/{pr_number}/reviews/{review_id}/comments?per_page=100",
      token,
      f"review {review_id} comments on PR #{pr_number}",
      api_url=base_url,
  )
  if not comments:
    return 0
  ids = [
      _positive_id(c.get("id")) for c in comments if isinstance(c, dict)
  ]
  valid = [cid for cid in ids if cid]
  return min(valid) if valid else 0


def _positive_id(value: Any) -> int:
  return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _with_comment_id(
    result: ReviewResult, response: Dict[str, Any]
) -> ReviewResult:
  if not result.ok:
    return result
  return dataclasses.replace(result, comment_id=_positive_id(response.get("id")))


@retry_on_exception(
    max_tries=3,
    initial_delay=3,
    backoff_factor=2,
    non_retryable=(GitHubClientError,),
)
def _delete_with_retries(
    url: str,
    token: str,
    *,
    session: Optional[requests.Session] = None,
) -> Any:
  with _open_github_session_client(session) as active:
    resp = active.delete(
        url,
        headers=_headers(token),
        timeout=_POST_TIMEOUT_SECONDS,
        allow_redirects=False,
    )
  _raise_if_retryable(resp, (token,))
  return resp


def _delete(url: str, token: str, what: str) -> bool:
  with _open_github_session_client() as session:
    try:
      resp = _delete_with_retries(url, token, session=session)
    except Exception as e:  # pylint: disable=broad-exception-caught
      logger.warning(
          "Failed to delete %s: %s", what, rest.scrub(str(e), (token,))
      )
      return False
  status = resp.status_code
  if 200 <= status < 300 or status == 404:
    return True
  logger.warning("Failed to delete %s: HTTP %d", what, status)
  return False
