"""Dependency-free credential and error redaction utilities (P10-EXIT-14).

Shared single source of truth imported by settings, database, security, repositories,
ingestion engine/runner, and API logging to prevent divergent regexes and circular imports.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Sequence

SENSITIVE_QUERY_TOKENS: tuple[str, ...] = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "sslpassword",
    "sslkey",
    "passfile",
    "credential",
    "sig",
    "signature",
)

_URL_PASSWORD_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^\s:@/?#]+:)([^\s@/?#]+)(@)")
_URL_QUERY_SECRET_RE = re.compile(
    r"([?&](?:password|passwd|pwd|sslpassword|sslkey|secret|token|api_?key|passfile|credential|sig|signature)=)([^&\s#]+)",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(r"((?:Bearer|ApiKey|Basic)\s+)[A-Za-z0-9_\-\.\+/=:%]+", re.IGNORECASE)
_KV_SECRET_RE = re.compile(
    r"""(["']?(?:password|passwd|pwd|secret|token|api_?key|sslpassword|sslkey|passfile|signing_?key|credential|authorization)["']?\s*[=:]\s*)(?!\s*(?:Bearer|Basic|ApiKey)\s)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&"']+)""",
    re.IGNORECASE,
)
_PG_SQL_DETAIL_RE = re.compile(
    r"\bDETAIL:\s*(?:Key\s*\([^)]*\)=\([^)]*\)|Failing row contains\s*\([^\n]*\))\s*",
    re.IGNORECASE,
)


_URL_EMBEDDED_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^\s<>\"')]+")


def _redact_bracketed_tag(text: str, tag: str, replacement: str) -> str:
    """Redacts `[<tag>...]` supporting nested brackets while ignoring brackets inside quotes."""
    needle = f"[{tag}:"
    lower_text = text.lower()
    out: list[str] = []
    pos = 0
    while True:
        start = lower_text.find(needle, pos)
        if start == -1:
            out.append(text[pos:])
            break
        out.append(text[pos:start])
        depth = 0
        in_quote: str | None = None
        escaped = False
        idx = start
        end = -1
        while idx < len(text):
            ch = text[idx]
            if in_quote is not None:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_quote:
                    # Handle doubled SQL quotes (`''`) inside single-quoted literals.
                    if idx + 1 < len(text) and text[idx + 1] == in_quote:
                        idx += 1
                    else:
                        in_quote = None
            else:
                if ch in ("'", '"'):
                    in_quote = ch
                elif ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        end = idx + 1
                        break
            idx += 1
        if end == -1:
            # Unterminated bracketed section: redact to end of line
            nl = text.find("\n", start)
            out.append(replacement)
            if nl == -1:
                pos = len(text)
                break
            pos = nl
        else:
            out.append(replacement)
            pos = end
    return "".join(out)


def _redact_embedded_url(match: re.Match[str]) -> str:
    raw = match.group(0)
    # Preserve common trailing sentence punctuation outside URL parsing.
    trailing = ""
    while raw and raw[-1] in ".,;:!":
        trailing = raw[-1] + trailing
        raw = raw[:-1]
    if not raw:
        return trailing
    return redact_url_for_log(raw, fallback="[redacted-url]") + trailing


def redact_url_for_log(
    raw_url: str,
    *,
    fallback: str = "[redacted-url]",
    extra_userinfo: str | None = None,
) -> str:
    """Masks URL passwords, IPv6-safely formats hosts, and redacts sensitive query parameters."""
    try:
        parsed = urllib.parse.urlsplit(raw_url)
        host = parsed.hostname or ""
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        port_str = f":{parsed.port}" if parsed.port is not None else ""
        if parsed.password is not None:
            user = parsed.username or ""
            netloc = f"{user}:***@{host}{port_str}"
        elif extra_userinfo:
            netloc = f"{extra_userinfo}@{host}{port_str}"
        else:
            netloc = parsed.netloc
        query = parsed.query
        if query:
            pairs = urllib.parse.parse_qsl(query, keep_blank_values=True)
            redacted_pairs = [
                (
                    k,
                    "***" if any(tok in k.lower() for tok in SENSITIVE_QUERY_TOKENS) else v,
                )
                for k, v in pairs
            ]
            query = urllib.parse.urlencode(redacted_pairs)
        return urllib.parse.urlunsplit((parsed.scheme, netloc, parsed.path, query, parsed.fragment))
    except Exception:
        return fallback


def sanitize_text(
    text: str,
    *,
    extra_secrets: Sequence[str] = (),
    max_len: int = 1024,
    strip_sql: bool = True,
) -> str:
    """Redacts URLs, encoded/raw secrets, auth headers, KV pairs, and SQL statements/params."""
    redacted = str(text if text is not None else "")
    for secret in sorted({s for s in extra_secrets if s}, key=len, reverse=True):
        redacted = redacted.replace(secret, "***")
        encoded = urllib.parse.quote(secret, safe="")
        if encoded and encoded != secret:
            redacted = redacted.replace(encoded, "***")
        decoded = urllib.parse.unquote(secret)
        if decoded and decoded != secret:
            redacted = redacted.replace(decoded, "***")

    if strip_sql:
        redacted = _redact_bracketed_tag(redacted, "parameters", "[parameters: <redacted>]")
        redacted = _redact_bracketed_tag(redacted, "sql", "[SQL: <redacted>]")
        redacted = _PG_SQL_DETAIL_RE.sub("DETAIL: Key (<redacted>) ", redacted)

    redacted = _URL_EMBEDDED_RE.sub(_redact_embedded_url, redacted)
    redacted = _URL_PASSWORD_RE.sub(r"\1***\3", redacted)
    redacted = _URL_QUERY_SECRET_RE.sub(r"\1***", redacted)
    redacted = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _KV_SECRET_RE.sub(r"\1[REDACTED]", redacted)

    # Also scrub URL-encoded password delimiters (`%40` / `%3A` after scheme)
    if max_len > 0 and len(redacted) > max_len:
        suffix = "...[TRUNCATED]"
        prefix_len = max(0, max_len - len(suffix))
        return redacted[:prefix_len] + suffix
    return redacted


def sanitize_exception_message(
    exc: BaseException,
    *,
    raw_url: str | None = None,
    extra_secrets: Sequence[str] = (),
    max_len: int = 1024,
) -> str:
    """Produces a bounded, redacted error string from an exception without SQL/DSN/secret leaks."""
    secrets: list[str] = list(extra_secrets)
    if raw_url:
        try:
            parsed = urllib.parse.urlsplit(raw_url)
            if parsed.password:
                secrets.append(parsed.password)
                secrets.append(urllib.parse.unquote(parsed.password))
                secrets.append(urllib.parse.quote(parsed.password, safe=""))
        except Exception:
            pass
        try:
            from sqlalchemy.engine import make_url

            sa_url = make_url(raw_url)
            if sa_url.password:
                secrets.append(sa_url.password)
                secrets.append(urllib.parse.unquote(sa_url.password))
        except Exception:
            pass
    try:
        raw_msg = str(exc)
    except Exception:
        raw_msg = f"<{type(exc).__name__}>"
    return sanitize_text(raw_msg, extra_secrets=secrets, max_len=max_len, strip_sql=True)
