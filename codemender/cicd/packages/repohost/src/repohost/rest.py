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

"""Shared HTTP helpers for repository host REST adapters."""

from collections.abc import Mapping, Sequence
import datetime
import os
import re
import ssl
import stat
from typing import Any
import urllib.parse

import certifi
import requests
from requests import adapters

from repohost.models import (
    RepoHostAuthError,
    RepoHostError,
    RepoHostRateLimitError,
)

_LINK_NEXT_RESULTS = re.compile(r'<([^>]+)>\s*;\s*rel="next"', re.IGNORECASE)
_BOOLEAN_CA_STRINGS = frozenset({"true", "false", "0", "1", "yes", "no"})
_WORKSPACE_ENV_VARS = ("GITHUB_WORKSPACE", "CI_PROJECT_DIR")

MAX_PAGINATION_PAGES = 100


def _has_control_chars(value: str) -> bool:
  """Returns True if value contains ASCII or C1 control characters."""
  return any(ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _scrub_url_for_error(url: Any, tokens: Sequence[str] = ()) -> str:
  """Scrubs configured tokens and embedded URL userinfo for error messages."""
  if not isinstance(url, str):
    return scrub(repr(url), tokens)
  redacted = url
  try:
    parsed = urllib.parse.urlsplit(url)
  except ValueError:
    parsed = None
  if parsed is not None and "@" in parsed.netloc:
    host_part = parsed.netloc.rsplit("@", 1)[1]
    redacted = urllib.parse.urlunsplit((
        parsed.scheme,
        f"[REDACTED]@{host_part}",
        parsed.path,
        parsed.query,
        parsed.fragment,
    ))
  return scrub(redacted, tokens)


def _reject_disabled_verify(verify: Any) -> None:
  """Raises RepoHostError if TLS certificate verification is disabled."""
  if verify is False or (isinstance(verify, int) and not verify):
    raise RepoHostError("TLS certificate verification cannot be disabled")


def _origin_tuple(url: str) -> tuple[str, str, int]:
  """Extracts normalized (scheme, hostname, effective_port) for a URL."""
  parsed = urllib.parse.urlsplit(url)
  scheme = (parsed.scheme or "").lower()
  hostname = (parsed.hostname or "").lower()
  try:
    port = parsed.port
  except ValueError:
    port = -1
  if port is None:
    port = 443 if scheme == "https" else (80 if scheme == "http" else -1)
  return (scheme, hostname, port)


def _extract_next_url(response: requests.Response) -> str | None:
  """Extracts the next page URL from response links or the Link header."""
  next_link = (response.links or {}).get("next")
  if isinstance(next_link, Mapping):
    url = str(next_link.get("url") or "").strip(" ")
    if url:
      return url
  headers = response.headers or {}
  link_header = headers.get("Link") or headers.get("link") or ""
  if link_header:
    match = _LINK_NEXT_RESULTS.search(str(link_header))
    if match:
      return match.group(1).strip(" ")
  return None


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
def validate_https_url(
    url: str,
    *,
    label: str = "URL",
    tokens: Sequence[str] = (),
) -> str:
  """Validates and normalizes an HTTPS repository host or API base URL.

  Args:
    url: Candidate repository host or API base URL.
    label: Human-readable field label included in error messages.
    tokens: Secret tokens to scrub from error messages.

  Returns:
    Normalized `https://` URL with surrounding whitespace trimmed, scheme and
    hostname lowercased, and trailing slashes stripped.

  Raises:
    RepoHostError: If `url` is not a valid `https://` endpoint or contains
      embedded userinfo, a query string, a fragment, whitespace, backslashes,
      or control characters.
  """
  safe_label = scrub(label, tokens)
  if not isinstance(url, str):
    raise RepoHostError(f"{safe_label} must be a non-empty string")
  if _has_control_chars(url):
    raise RepoHostError(f"{safe_label} must not contain control characters")
  trimmed = url.strip()
  if not trimmed:
    raise RepoHostError(f"{safe_label} must not be empty")
  if any(ch.isspace() for ch in trimmed):
    raise RepoHostError(f"{safe_label} must not contain whitespace")
  if "\\" in trimmed:
    raise RepoHostError(f"{safe_label} must not contain backslashes")
  if "?" in trimmed:
    raise RepoHostError(f"{safe_label} must not contain a query string")
  if "#" in trimmed:
    raise RepoHostError(f"{safe_label} must not contain a fragment")
  try:
    parsed = urllib.parse.urlsplit(trimmed)
  except ValueError as error:
    raise RepoHostError(
        f"Invalid {safe_label}: {scrub(str(error), tokens)}"
    ) from error
  safe_url = _scrub_url_for_error(trimmed, tokens)
  if parsed.scheme.lower() != "https" or not trimmed.lower().startswith(
      "https://"
  ):
    raise RepoHostError(
        f"{safe_label} must use the https:// scheme: {safe_url}"
    )
  netloc = parsed.netloc
  if (
      parsed.username is not None
      or parsed.password is not None
      or "@" in netloc
  ):
    raise RepoHostError(f"{safe_label} must not contain embedded userinfo")
  hostname = parsed.hostname
  if not hostname:
    raise RepoHostError(f"{safe_label} must include a non-empty hostname")
  if netloc.startswith("["):
    bracket_end = netloc.find("]")
    port_suffix = netloc[bracket_end + 1 :] if bracket_end != -1 else ""
  else:
    port_suffix = netloc[netloc.find(":") :] if ":" in netloc else ""
  if port_suffix:
    port_text = port_suffix[1:] if port_suffix.startswith(":") else ""
    if (
        not port_suffix.startswith(":")
        or not port_text
        or not port_text.isascii()
        or not port_text.isdigit()
    ):
      raise RepoHostError(
          f"{safe_label} specifies an invalid port: {safe_url}"
      )
    port_number = int(port_text)
    if not 1 <= port_number <= 65535:
      raise RepoHostError(
          f"{safe_label} specifies a port out of range (1-65535): {safe_url}"
      )
    normalized_port = f":{port_number}"
  else:
    try:
      parsed_port = parsed.port
    except ValueError as error:
      raise RepoHostError(
          f"{safe_label} specifies an invalid port: {safe_url}"
      ) from error
    normalized_port = f":{parsed_port}" if parsed_port is not None else ""
  normalized_host = hostname.lower()
  if ":" in normalized_host:
    normalized_host = f"[{normalized_host}]"
  normalized_path = parsed.path.rstrip("/")
  return f"https://{normalized_host}{normalized_port}{normalized_path}"


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
class _SSLContextHTTPAdapter(adapters.HTTPAdapter):
  """HTTPAdapter enforcing a pinned SSLContext with strict TLS checks."""

  def __init__(self, ssl_context: ssl.SSLContext, **kwargs: Any) -> None:
    self.ssl_context = ssl_context
    super().__init__(**kwargs)

  def init_poolmanager(
      self,
      connections: int,
      maxsize: int,
      block: bool = adapters.DEFAULT_POOLBLOCK,
      **pool_kwargs: Any,
  ) -> None:
    pool_kwargs["ssl_context"] = self.ssl_context
    pool_kwargs["cert_reqs"] = "CERT_REQUIRED"
    pool_kwargs.pop("ca_certs", None)
    pool_kwargs.pop("ca_cert_dir", None)
    super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)

  def proxy_manager_for(self, proxy: str, **proxy_kwargs: Any) -> Any:
    proxy_kwargs["ssl_context"] = self.ssl_context
    if not proxy.lower().startswith("socks"):
      proxy_kwargs["proxy_ssl_context"] = self.ssl_context
    proxy_kwargs["cert_reqs"] = "CERT_REQUIRED"
    proxy_kwargs.pop("ca_certs", None)
    proxy_kwargs.pop("ca_cert_dir", None)
    return super().proxy_manager_for(proxy, **proxy_kwargs)

  def build_connection_pool_key_attributes(
      self,
      request: requests.PreparedRequest,
      verify: Any,
      cert: Any = None,
  ) -> tuple[dict[str, Any], dict[str, Any]]:
    _reject_disabled_verify(verify)
    host_params, pool_kwargs = super().build_connection_pool_key_attributes(
        request, True, cert
    )
    pool_kwargs["ssl_context"] = self.ssl_context
    pool_kwargs["cert_reqs"] = "CERT_REQUIRED"
    pool_kwargs.pop("ca_certs", None)
    pool_kwargs.pop("ca_cert_dir", None)
    return host_params, pool_kwargs

  def cert_verify(
      self,
      conn: Any,
      url: str,
      verify: Any,
      cert: Any,
  ) -> None:
    _reject_disabled_verify(verify)
    super().cert_verify(conn, url, True, cert)
    if url.lower().startswith("https"):
      conn.cert_reqs = "CERT_REQUIRED"
      conn.ca_certs = None
      conn.ca_cert_dir = None
      conn.ssl_context = self.ssl_context

  def send(
      self,
      request: requests.PreparedRequest,
      stream: bool = False,
      timeout: Any = None,
      verify: Any = True,
      cert: Any = None,
      proxies: Any = None,
  ) -> requests.Response:
    _reject_disabled_verify(verify)
    # Pass verify=True so env-merged REQUESTS_CA_BUNDLE / CURL_CA_BUNDLE
    # strings cannot override or append unvalidated roots into ssl_context.
    return super().send(
        request,
        stream=stream,
        timeout=timeout,
        verify=True,
        cert=cert,
        proxies=proxies,
    )


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
def validate_ca_bundle(
    ca_bundle: Any,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
  """Canonicalizes and validates a custom CA PEM bundle file path.

  Args:
    ca_bundle: Path to a PEM-encoded CA bundle residing outside the CI
      repository workspace.
    env: Optional environment mapping overriding `os.environ` when checking
      `GITHUB_WORKSPACE` and `CI_PROJECT_DIR`.

  Returns:
    Canonical filesystem path resolved via `os.path.realpath()`.

  Raises:
    RepoHostError: If `ca_bundle` is a boolean, boolean string, non-path value,
      empty/whitespace string, contains control characters, resolves equal to
      or inside `$GITHUB_WORKSPACE` or `$CI_PROJECT_DIR`, does not exist, is
      not a readable regular file, or contains no valid X.509 PEM certificate.
  """
  if isinstance(ca_bundle, bool):
    raise RepoHostError("Custom CA bundle must be a file path, not a boolean")
  raw: Any = (
      os.fspath(ca_bundle)
      if isinstance(ca_bundle, os.PathLike)
      else ca_bundle
  )
  if not isinstance(raw, str):
    raise RepoHostError("Custom CA bundle must be a file path string")
  if _has_control_chars(raw):
    raise RepoHostError(
        "Custom CA bundle path must not contain control characters"
    )
  cleaned = raw.strip()
  if not cleaned:
    raise RepoHostError("Custom CA bundle path must not be empty")
  if cleaned.lower() in _BOOLEAN_CA_STRINGS:
    raise RepoHostError(
        "Custom CA bundle must be a file path, not a boolean string: "
        f"{cleaned!r}"
    )
  canonical = os.path.realpath(cleaned)
  environ = os.environ if env is None else env
  for var_name in _WORKSPACE_ENV_VARS:
    workspace_raw = environ.get(var_name)
    if not isinstance(workspace_raw, str):
      continue
    workspace_trimmed = workspace_raw.strip()
    if not workspace_trimmed:
      continue
    workspace_canonical = os.path.realpath(workspace_trimmed)
    try:
      common = os.path.commonpath((canonical, workspace_canonical))
    except ValueError:
      continue
    if canonical == workspace_canonical or common == workspace_canonical:
      raise RepoHostError(
          f"Custom CA bundle path must not reside inside ${var_name}: "
          f"{canonical}"
      )
  try:
    file_stat = os.stat(canonical)
  except OSError as error:
    raise RepoHostError(
        f"Custom CA bundle file is not accessible: {canonical}: {error}"
    ) from error
  if not stat.S_ISREG(file_stat.st_mode):
    raise RepoHostError(
        f"Custom CA bundle path must be a regular file: {canonical}"
    )
  probe_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
  try:
    probe_context.load_verify_locations(cafile=canonical)
  except (ssl.SSLError, OSError) as error:
    raise RepoHostError(
        "Custom CA bundle does not contain a valid PEM certificate: "
        f"{canonical}: {error}"
    ) from error
  if probe_context.cert_store_stats().get("x509", 0) <= 0:
    raise RepoHostError(
        f"Custom CA bundle contains no valid PEM certificate: {canonical}"
    )
  return canonical


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0013
def create_session(
    ca_bundle: str | os.PathLike[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> requests.Session:
  """Creates a requests.Session with strict TLS verification and optional CA.

  When `ca_bundle` is `None`, the session verifies TLS against the default
  `certifi` public root store. When `ca_bundle` is supplied, it is validated
  fail-closed and appended onto the `certifi` root store inside a pinned
  `ssl.SSLContext` mounted on `https://` rather than replacing `certifi`.

  Args:
    ca_bundle: Optional path to a custom PEM-encoded CA bundle.
    env: Optional environment mapping overriding `os.environ` when checking
      `GITHUB_WORKSPACE` and `CI_PROJECT_DIR`.

  Returns:
    A configured `requests.Session` with TLS verification enforced.

  Raises:
    RepoHostError: If `ca_bundle` fails validation or cannot be loaded into the
      TLS context.
  """
  default_ca = certifi.where()
  canonical_ca: str | None = None
  if ca_bundle is not None:
    canonical_ca = validate_ca_bundle(ca_bundle, env=env)
  ssl_context = ssl.create_default_context(cafile=default_ca)
  ssl_context.check_hostname = True
  ssl_context.verify_mode = ssl.CERT_REQUIRED
  if canonical_ca is not None:
    try:
      ssl_context.load_verify_locations(cafile=canonical_ca)
    except (ssl.SSLError, OSError) as error:
      raise RepoHostError(
          f"Failed to load custom CA bundle: {canonical_ca}: {error}"
      ) from error
  session = requests.Session()
  session.verify = default_ca if canonical_ca is None else True
  session.mount("https://", _SSLContextHTTPAdapter(ssl_context))
  return session


def scrub(text: str, tokens: Sequence[str] = ()) -> str:
  """Redacts secret tokens from error strings and response payloads."""
  for secret in tokens:
    if secret:
      text = text.replace(secret, "[REDACTED]")
  return text


def is_rate_limit(response: requests.Response) -> bool:
  """Returns True if the HTTP response indicates API rate limiting."""
  if response.status_code == 429:
    return True
  if response.status_code == 403:
    lower_headers = {
        str(key).lower(): str(value)
        for key, value in (response.headers or {}).items()
    }
    if (
        lower_headers.get("ratelimit-remaining") == "0"
        or lower_headers.get("x-ratelimit-remaining") == "0"
    ):
      return True
    text_lower = (response.text or "").lower()
    if "rate limit" in text_lower or "abuse detection" in text_lower:
      return True
  return False


def check_response(
    response: requests.Response,
    context: str,
    tokens: Sequence[str] = (),
    *,
    host_name: str,
) -> None:
  """Raises a scrubbed RepoHostError subclass for HTTP error responses."""
  safe_text = scrub(response.text or "", tokens)
  safe_context = scrub(context, tokens)
  if is_rate_limit(response):
    raise RepoHostRateLimitError(
        f"{host_name} API rate limit exceeded for {safe_context}: {safe_text}"
    )
  if response.status_code in (401, 403):
    raise RepoHostAuthError(
        f"{host_name} API authentication failed ({response.status_code}) for "
        f"{safe_context}: {safe_text}"
    )
  if response.status_code >= 400:
    raise RepoHostError(
        f"{host_name} API error {response.status_code} for {safe_context}: "
        f"{safe_text}"
    )
  if 300 <= response.status_code < 400:
    raise RepoHostError(
        f"{host_name} API unexpected redirect ({response.status_code}) for "
        f"{safe_context}: {safe_text}"
    )


def parse_utc_timestamp(value: Any) -> datetime.datetime | None:
  """Parses an ISO-8601 string or datetime into a UTC-aware datetime.

  Args:
    value: Raw timestamp value from a repository host API payload.

  Returns:
    A timezone-aware UTC `datetime.datetime`, or `None` if `value` is empty
    or cannot be parsed as ISO-8601.
  """
  if value is None:
    return None
  if isinstance(value, datetime.datetime):
    if value.tzinfo is None:
      return value.replace(tzinfo=datetime.timezone.utc)
    return value.astimezone(datetime.timezone.utc)
  if not isinstance(value, str):
    return None
  raw = value.strip()
  if not raw:
    return None
  if raw.endswith("z"):
    raw = raw[:-1] + "Z"
  try:
    parsed = datetime.datetime.fromisoformat(raw)
  except ValueError:
    return None
  if parsed.tzinfo is None:
    return parsed.replace(tzinfo=datetime.timezone.utc)
  return parsed.astimezone(datetime.timezone.utc)


def parse_json(
    response: requests.Response, context: str, tokens: Sequence[str] = ()
) -> Any:
  """Parses JSON from a response, raising a scrubbed RepoHostError on failure."""
  try:
    return response.json()
  except ValueError as error:
    raise RepoHostError(
        f"Invalid JSON response for {scrub(context, tokens)}: "
        f"{scrub(str(error), tokens)} ({scrub(response.text or '', tokens)})"
    ) from error


def _validate_pagination_url(
    candidate_url: str,
    expected_origin: tuple[str, str, int],
    expected_prefix: str,
    context: str,
    tokens: Sequence[str],
) -> None:
  """Validates origin and API path prefix for a pagination target URL."""
  safe_context = scrub(context, tokens)
  safe_url = _scrub_url_for_error(candidate_url, tokens)
  if (
      not isinstance(candidate_url, str)
      or _has_control_chars(candidate_url)
      or any(ch.isspace() for ch in candidate_url)
      or "\\" in candidate_url
  ):
    raise RepoHostError(
        f"Refusing to follow invalid pagination URL for {safe_context}: "
        f"{safe_url}"
    )
  try:
    parsed = urllib.parse.urlsplit(candidate_url)
  except ValueError as error:
    raise RepoHostError(
        f"Refusing to follow invalid pagination URL for {safe_context}: "
        f"{safe_url}"
    ) from error
  if (
      parsed.username is not None
      or parsed.password is not None
      or "@" in parsed.netloc
  ):
    raise RepoHostError(
        "Refusing to follow pagination URL with embedded userinfo for "
        f"{safe_context}"
    )
  if _origin_tuple(candidate_url) != expected_origin:
    raise RepoHostError(
        "Refusing to follow cross-origin pagination URL for "
        f"{safe_context}: {safe_url}"
    )
  candidate_path = parsed.path
  if ".." in candidate_path.split("/") or ".." in urllib.parse.unquote(
      candidate_path
  ).split("/"):
    raise RepoHostError(
        "Refusing to follow pagination URL outside API path prefix for "
        f"{safe_context}: {safe_url}"
    )
  if expected_prefix:
    matches_prefix = (
        candidate_path == expected_prefix
        or candidate_path.startswith(f"{expected_prefix}/")
    )
  else:
    matches_prefix = candidate_path.startswith("/")
  if not matches_prefix:
    raise RepoHostError(
        "Refusing to follow pagination URL outside API path prefix for "
        f"{safe_context}: {safe_url}"
    )


# Governing: docs/openspec/specs/tech/components/repohost/spec.md#req-0012
def get_pages(
    session: Any,
    url: str,
    context: str,
    *,
    api_url: str,
    headers: Mapping[str, str],
    tokens: Sequence[str] = (),
    host_name: str,
    max_pages: int = MAX_PAGINATION_PAGES,
) -> list[dict[str, Any]]:
  """Fetches all pages of a paginated GET endpoint within the API scope."""
  normalized_api_url = validate_https_url(
      api_url, label=f"{host_name} API URL", tokens=tokens
  )
  expected_origin = _origin_tuple(normalized_api_url)
  expected_prefix = urllib.parse.urlsplit(normalized_api_url).path
  results: list[dict[str, Any]] = []
  current_url: str | None = url
  http_session = session if session is not None else requests
  pages_fetched = 0

  while current_url:
    if pages_fetched >= max_pages:
      raise RepoHostError(
          f"{host_name} API pagination exceeded maximum page limit "
          f"({max_pages}) for {scrub(context, tokens)}"
      )
    _validate_pagination_url(
        current_url, expected_origin, expected_prefix, context, tokens
    )
    try:
      response = http_session.get(
          current_url,
          headers=headers,
          timeout=15,
          allow_redirects=False,
      )
    except requests.RequestException as error:
      raise RepoHostError(
          f"{host_name} API request failed for {scrub(context, tokens)}: "
          f"{scrub(str(error), tokens)}"
      ) from error
    check_response(response, context, tokens, host_name=host_name)
    data = parse_json(response, context, tokens)
    if isinstance(data, list):
      results.extend(item for item in data if isinstance(item, dict))
    pages_fetched += 1
    current_url = _extract_next_url(response)
  return results
