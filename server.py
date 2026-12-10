"""
GuardX - Code Security Auditor MCP Server
=========================================

A keyless, *defensive* (blue-team) security toolkit exposed over the
Model Context Protocol (MCP). It inspects **local codebases** rather than
live websites, so it complements offensive recon tooling instead of
duplicating it.

Tools:
  1. scan_secrets(path)          - find hardcoded secrets/credentials in code
  2. audit_dependencies(path)    - check dependencies against the OSV vuln DB
  3. check_pwned_password(pw)    - check a password against Have I Been Pwned
                                   (k-anonymity: only a hash prefix is sent)
  4. check_pwned_passwords(pws)  - batch version of (3): one summary line
                                   per password, one range request per
                                   distinct hash prefix
  5. generate_baseline(path)     - emit the finding hashes for the current
                                   scan, ready to write to .guardx-baseline
Prompt:
  audit_this_codebase_prompt     - "audit this codebase" template chaining
                                   scan_secrets + audit_dependencies into a
                                   remediation summary

No API keys are required and all tools are read-only / privacy-preserving.
Use only on code and credentials you own or are authorized to assess.
"""

from __future__ import annotations

import fnmatch
import math
import os
import re
import json
import asyncio
import hashlib
import random
import subprocess
import time
import xml.etree.ElementTree as ET
from urllib.parse import unquote
from collections import Counter
from datetime import datetime
from functools import cmp_to_key

import httpx
from mcp.server.fastmcp import FastMCP

mcp = FastMCP("guardx")

USER_AGENT = "guardx-mcp/1.0"
HTTP_TIMEOUT = 20.0


# ---------------------------------------------------------------------------
# Tool 1: secret scanning
# ---------------------------------------------------------------------------

# name -> (severity, compiled regex). Patterns favour low false-positives.
# Severities: HIGH = a live credential or private-key material — rotate
# immediately. MED = credential-like heuristic with real false-positive
# risk (generic assignments). LOW = weak or context-poor signal.
SECRET_PATTERNS = {
    "AWS Access Key ID": (
        "HIGH",
        re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    "AWS Secret Access Key": (
        "HIGH",
        re.compile(
            r"(?i)aws.{0,20}?(secret|key).{0,5}['\"][0-9a-zA-Z/+]{40}['\"]"
        ),
    ),
    "AWS Session Token": (
        "HIGH",
        # STS session tokens are long base64 blobs starting with the
        # literal prefix FQoGZXIvYXdz; 40+ trailing chars (52 total)
        # keeps truncated examples and short lookalikes clean while
        # real tokens (hundreds of chars) match comfortably.
        re.compile(r"\bFQoGZXIvYXdz[A-Za-z0-9+/=]{40,}"),
    ),
    "GitHub Token": (
        "HIGH",
        re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b"),
    ),
    "Slack Token": (
        "HIGH",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    ),
    "Google API Key": (
        "HIGH",
        re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    ),
    "Stripe Secret Key": (
        "HIGH",
        re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b"),
    ),
    "Stripe Restricted Key": (
        "HIGH",
        re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b"),
    ),
    "Discord Bot Token": (
        "HIGH",
        re.compile(
            r"\b(?:mfa\.[\w\-]{84}|[MN][A-Za-z\d]{23}\.[\w\-]{6}\.[\w\-]{27})\b"
        ),
    ),
    "Slack Webhook URL": (
        "HIGH",
        re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,}"
        ),
    ),
    "GitLab Personal Access Token": (
        "HIGH",
        re.compile(r"\bglpat-[0-9A-Za-z_\-]{20,}\b"),
    ),
    "SendGrid API Key": (
        "HIGH",
        re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{30,}\b"),
    ),
    "Credential in URL": (
        "HIGH",
        re.compile(
            r"(?i)\b(?:https?|ftp|ssh|postgres(?:ql)?|mysql|mongodb(?:\+srv)?"
            r"|redis|amqp)://[^\s/'\":@]+:[^\s/'\"@]+@[^\s/'\"@]+"
        ),
    ),
    "Private Key Block": (
        "HIGH",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    "Generic Secret Assignment": (
        "MED",
        re.compile(
            r"(?i)(?:api[_-]?key|secret|token|passwd|password)\s*[:=]\s*"
            r"['\"][^'\"\s]{8,}['\"]"
        ),
    ),
    "JWT": (
        "HIGH",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    ),
}

IGNORE_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__",
    "dist", "build", ".idea", ".vscode", "vendor", ".mypy_cache",
}
# Extensions we skip (binaries / non-source).
SKIP_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar",
    ".exe", ".dll", ".so", ".dylib", ".woff", ".woff2", ".ttf", ".mp4",
    ".mp3", ".class", ".jar", ".pyc", ".lock",
}
MAX_FILE_BYTES = 1_000_000  # skip files larger than ~1 MB


def _format_byte_limit(limit: int) -> str:
    """Human-readable label for a byte limit used in scan headers.

    Exactly ``1 MB`` for 1_000_000, whole megabytes as ``N MB``,
    otherwise one decimal place (e.g. 500_000 → ``0.5 MB``).
    """
    mb = limit / 1_000_000
    if limit == 1_000_000:
        return "1 MB"
    if mb == int(mb):
        return f"{int(mb)} MB"
    return f"{mb:.1f} MB"


# Long (e.g. minified) lines are scanned in overlapping windows instead of
# being skipped outright. The 500-char overlap guarantees a secret sitting
# on a window boundary is still caught.
LONG_LINE_WINDOW = 2000
LONG_LINE_STEP = 1500


def _load_gitignore(scan_root: str) -> list[str]:
    """Return the raw (comment/blank-stripped) patterns from a `.gitignore`
    sitting at the scan root, or [] when there is no readable one."""
    patterns = []
    gi = os.path.join(scan_root, ".gitignore")
    try:
        with open(gi, "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    patterns.append(stripped)
    except OSError:
        pass
    return patterns


def _seg_match(pat_segs: list[str], path_segs: list[str]) -> bool:
    """Match pattern segments against path segments; a `**` pattern segment
    consumes zero or more path segments. Within a segment, `*`, `?` and
    `[...]` follow fnmatch semantics (`*` never crosses a `/`, since each
    segment is matched individually)."""
    def rec(pi: int, si: int) -> bool:
        if pi == len(pat_segs):
            return si == len(path_segs)
        if pat_segs[pi] == "**":
            return any(rec(pi + 1, k) for k in range(si, len(path_segs) + 1))
        if si == len(path_segs):
            return False
        return fnmatch.fnmatchcase(path_segs[si], pat_segs[pi]) and rec(pi + 1, si + 1)
    return rec(0, 0)


def _gitignore_ignored(patterns: list[str], rel_path: str, is_dir: bool) -> bool:
    """True when `rel_path` (posix-style, relative to the scan root) is
    ignored by `patterns` following the practical subset of gitignore rules:
    basename patterns match at any depth (dir matches cascade to their
    contents), patterns containing `/` (beyond a trailing one) or a leading
    `/` are anchored to the scan root, a trailing `/` restricts to
    directories, `!` negates, and the last matching pattern wins. Directory
    pruning happens in `os.walk`, so a matched dir's children are never
    visited."""
    rel = rel_path.replace(os.sep, "/")
    rel_segs = rel.split("/")
    ignored = False
    for raw in patterns:
        neg = raw.startswith("!")
        pat = raw[1:] if neg else raw
        dir_only = pat.endswith("/")
        body = pat.rstrip("/")
        anchored = body.startswith("/")
        body = body.lstrip("/")
        if not body:
            continue
        anchored = anchored or "/" in body
        if anchored:
            match = _seg_match(body.split("/"), rel_segs)
        else:
            match = any(fnmatch.fnmatchcase(seg, body) for seg in rel_segs)
        if match and not (dir_only and not is_dir):
            # A dir-only pattern ignores only directories; when a matched
            # dir is pruned in os.walk its contents vanish with it.
            ignored = not neg
    return ignored


def _parse_exclude(exclude: str | None) -> list[str]:
    """Split a comma-separated `--exclude` string into clean patterns."""
    if not exclude:
        return []
    return [p.strip() for p in exclude.split(",") if p.strip()]


def _excluded(patterns: list[str], rel_path: str) -> bool:
    """True when `rel_path` (posix-style, relative to the scan root) matches
    any user-supplied exclude pattern. Patterns with `/` are matched against
    the full relative path (segment-wise, `*` never crosses `/`, `**` may);
    bare patterns match any path segment. Directory matches cascade because
    matched dirs are pruned from `os.walk`."""
    rel = rel_path.replace(os.sep, "/")
    rel_segs = rel.split("/")
    for pat in patterns:
        if "/" in pat:
            if _seg_match(pat.split("/"), rel_segs):
                return True
        elif any(fnmatch.fnmatchcase(seg, pat) for seg in rel_segs):
            return True
    return False


def _line_windows(line: str):
    """Yield the scan window(s) for a line: the whole line, or overlapping
    chunks when it exceeds LONG_LINE_WINDOW."""
    if len(line) <= LONG_LINE_WINDOW:
        yield line
        return
    for start in range(0, len(line), LONG_LINE_STEP):
        yield line[start:start + LONG_LINE_WINDOW]
        if start + LONG_LINE_WINDOW >= len(line):
            break


def _match_line(line: str):
    """Return (name, severity, secret) for the first secret-pattern hit in
    `line`, or None when the line is clean. Long lines are scanned in
    overlapping windows; at most one finding per line is returned."""
    for window in _line_windows(line):
        for name, (severity, pattern) in SECRET_PATTERNS.items():
            m = pattern.search(window)
            if m:
                return name, severity, m.group(0)
    return None


# Entropy fallback: catches custom token formats no known pattern covers.
# A 20-char string can carry at most log2(20) ~= 4.32 bits/char, so the
# 4.0 threshold with a 20-char floor only fires on genuinely mixed
# alphabets; plain English (3.6-3.8) and pure hex hashes (3.4-3.7) stay
# below it. Quoted strings only, and the charset excludes `:` and `/`
# so URLs are not split into flaggable fragments.
ENTROPY_MIN_LENGTH = 20
ENTROPY_THRESHOLD = 4.0
_QUOTED_TOKEN_RE = re.compile(r"""["']([A-Za-z0-9_+\-=.]{20,})["']""")


def _shannon_entropy(text: str) -> float:
    """Shannon entropy of `text` in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _entropy_hit(line: str, threshold: float = ENTROPY_THRESHOLD):
    """Return ("High-Entropy String", "LOW", candidate) for the first
    quoted string in `line` that is long and high-entropy, or None.

    Deliberately separate from `_match_line`: the pattern suite's
    false-positive cases assert `_match_line` returns None, and entropy
    is a LOW heuristic, not a pattern — `scan_secrets` only consults
    this after the patterns miss, so a known pattern always wins and
    the one-finding-per-line rule is preserved."""
    for m in _QUOTED_TOKEN_RE.finditer(line):
        candidate = m.group(1)
        if len(candidate) >= ENTROPY_MIN_LENGTH and (
            _shannon_entropy(candidate) >= threshold
        ):
            return "High-Entropy String", "LOW", candidate
    return None


# Config-file credential heuristic: in config files, a credential-named
# key with a real-looking value is worth a MED finding even when no
# known pattern matches — most often because the value is unquoted
# (`.env`, YAML, INI) or the assignment uses `:` (YAML/JSON), both of
# which the generic assignment pattern misses. Registry credential
# files (`.npmrc`, `.pypirc`) are config files too: a `.pypirc`
# `password = ...` line and an `.npmrc` `//host/:_authToken=...` line
# are live registry credentials. Only the key's last
# `-`/`_`/`/`-split token needs to be credential-like, so
# `password_length` or `secret_santa` stay clean, and placeholder
# values (changeme, ${VAR} references, masked ***) are skipped.
_CONFIG_EXTS = {".ini", ".cfg", ".conf", ".yaml", ".yml", ".json",
                ".toml", ".properties"}
_CONFIG_CRED_TOKENS = {"password", "passwd", "pwd", "secret", "token",
                        "authtoken", "apikey", "api_key", "accesskey",
                        "privatekey", "auth", "credential"}
_CONFIG_PLACEHOLDERS = {"changeme", "change-me", "example", "placeholder",
                         "your-password", "your-secret", "your_api_key",
                         "password", "secret", "token", "xxx", "none",
                         "null", "true", "false"}
_CONFIG_ASSIGN_RE = re.compile(
    r"""^\s*(?:export\s+)?["']?([A-Za-z0-9_.\-]+)["']?\s*[:=]\s*"""
    r"""["']?([^"'\s,;]+)["']?,?\s*$"""
)


def _is_config_file(filename: str) -> bool:
    base = os.path.basename(filename)
    if (base in (".env", ".npmrc", ".pypirc")
            or base.startswith(".env.")):
        return True
    return os.path.splitext(base)[1].lower() in _CONFIG_EXTS


# npm registry auth lines are scoped: `//host/:key=value` (the host may
# carry a scope path, `//host/@scope/:key=value`). The key is the part
# after `/:`, so `_authToken` and `password` take the same verdict as
# their bare `key=value` forms below.
_NPMRC_AUTH_RE = re.compile(
    r"""^//[^:\s]+/:([A-Za-z0-9_.\-]+)\s*=\s*["']?([^"'\s,;]+)["']?,?\s*$"""
)


def _config_credential_decision(key: str, value: str):
    """Shared verdict for a credential-named key and its value: return
    ("Config Credential", "MED", value) when the key's last
    `-`/`_`/`/`-split token is credential-like and the value is a
    real-looking secret, or None. Placeholder values (changeme,
    `${VAR}` references, masked `***`) and non-credential names
    (`password_length`, `secret_santa`) stay clean."""
    tokens = re.split(r"[_.\-]", key.lower())
    if tokens[-1] not in _CONFIG_CRED_TOKENS:
        return None
    lowered = value.lower()
    if (len(value) < 4 or lowered in _CONFIG_PLACEHOLDERS
            or lowered.startswith("${") or lowered.startswith("<")
            or set(value) <= set("*x")):
        return None
    return "Config Credential", "MED", value


def _config_credential_hit(line: str, filename: str):
    """Return ("Config Credential", "MED", value) for a credential-named
    key with a non-placeholder value in a config file, or None.

    Deliberately separate from `_match_line`: it only runs on config
    files and only after the patterns miss, so code files are
    unaffected and a known pattern always wins.

    Registry credential files (`.npmrc`, `.pypirc`) get the same
    key-name detection as `.env` files: a `.pypirc` `password = ...`
    line and an `.npmrc` `//registry.npmjs.org/:_authToken=...` line
    are both live credentials for a package registry, not generic
    assignments.
    """
    if not _is_config_file(filename):
        return None
    stripped = line.strip()
    if not stripped:
        return None
    # npm scoped-auth lines start with `/`, which the comment guard
    # below would reject, so try that form first for .npmrc files.
    if os.path.basename(filename) == ".npmrc":
        m = _NPMRC_AUTH_RE.match(stripped)
        if m:
            return _config_credential_decision(m.group(1), m.group(2))
    if stripped[0] in "#;/" or stripped.startswith("//"):
        return None
    m = _CONFIG_ASSIGN_RE.match(stripped)
    if not m:
        return None
    return _config_credential_decision(m.group(1), m.group(2))


# IaC credential heuristic: in infrastructure-as-code files, a hardcoded
# credential inside a resource block that actually provisions a credential
# store (a database, a cache with auth, a SQL server) is a HIGH finding —
# the value is a live credential for a deployed service, not a generic
# assignment. Block-awareness matters: the same `password = ...` line in
# an unrelated resource (or outside any sensitive block) is left to the
# generic/config heuristics instead of being promoted. Terraform
# (`.tf`) blocks are tracked by brace depth, so the context ends when
# the resource block closes; CloudFormation/ARM templates (`.json`,
# `.yaml`) carry no braces to count, so their context lasts until the
# next `Type:` declaration. `.tfvars` files have no resource blocks at
# all, so every credential-named assignment in one is treated as IaC
# (a tfvars file is, by definition, values for a deployment).
_IAC_EXTS = {".tf", ".tfvars", ".json", ".yaml", ".yml"}
_IAC_TF_RESOURCE_RE = re.compile(
    r"""^\s*resource\s+"([^"]+)"\s+"[^"]+"\s*\{"""
)
_IAC_TYPE_RE = re.compile(
    r"""^\s*"(?i:type)"?\s*[:=]\s*"?"""
    r"""(AWS::[A-Za-z0-9:]+|Microsoft\.[A-Za-z0-9/._\-]+)"?,?\s*$"""
    r"""|^\s*(?i:type)\s*[:=]\s*"?"""
    r"""(AWS::[A-Za-z0-9:]+|Microsoft\.[A-Za-z0-9/._\-]+)"?,?\s*$"""
)
_IAC_TF_SENSITIVE_PREFIXES = (
    "aws_db_", "aws_rds_", "aws_redshift_", "aws_elasticache_",
    "azurerm_sql_", "azurerm_mysql_", "azurerm_postgresql_",
    "azurerm_mariadb_",
)
_IAC_CFN_SENSITIVE_TYPES = {
    "AWS::RDS::DBInstance", "AWS::RDS::DBCluster",
    "AWS::Redshift::Cluster", "AWS::DocDB::DBCluster",
    "AWS::ElastiCache::ReplicationGroup", "AWS::ElastiCache::CacheCluster",
}
_IAC_ARM_SENSITIVE_TYPES = {
    "Microsoft.DBforMySQL/servers", "Microsoft.DBforPostgreSQL/servers",
    "Microsoft.DBforMariaDB/servers", "Microsoft.Sql/servers",
    "Microsoft.DocumentDB/databaseAccounts",
}
_IAC_ASSIGN_RE = re.compile(
    r"""^\s*"?([A-Za-z0-9_.\-]+)"?\s*[:=]\s*"""
    r"""["']?([^"'\s,;]+)["']?,?\s*$"""
)
_IAC_REFERENCE_PREFIXES = ("var.", "local.", "data.", "module.",
                           "random_password.", "aws_", "azurerm_")


def _is_iac_file(filename: str) -> bool:
    return os.path.splitext(os.path.basename(filename))[1].lower() in _IAC_EXTS


def _iac_resource_type(line: str):
    """Resource type declared on `line`, or None.

    Terraform: `resource "aws_db_instance" "main" {`. CloudFormation /
    ARM: a `Type:` / `"Type":` line naming an `AWS::...` or
    `Microsoft....` resource type."""
    m = _IAC_TF_RESOURCE_RE.match(line)
    if m:
        return m.group(1)
    m = _IAC_TYPE_RE.match(line.strip())
    if m:
        return m.group(1) or m.group(2)
    return None


def _iac_resource_sensitive(resource_type: str | None) -> bool:
    """True when `resource_type` provisions a credential store."""
    if resource_type is None:
        return False
    if resource_type == "tfvars":
        return True
    if resource_type.startswith(_IAC_TF_SENSITIVE_PREFIXES):
        return True
    return (resource_type in _IAC_CFN_SENSITIVE_TYPES
            or resource_type in _IAC_ARM_SENSITIVE_TYPES)


def _iac_key_is_credential(key: str) -> bool:
    """True when the key's last name token is credential-like.

    Splits on `_`/`.`/`-` and on camelCase boundaries, so
    `master_password`, `MasterUserPassword`, and
    `administratorLoginPassword` all end in `password` while
    `password_length` and `secret_santa` stay clean."""
    parts = re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+",
                       key.replace("_", " ").replace(".", " ").replace("-", " "))
    if not parts:
        return False
    return parts[-1].lower() in _CONFIG_CRED_TOKENS


def _iac_credential_hit(line: str, filename: str, resource_type: str | None):
    """Return ("IaC Credential", "HIGH", value) for a hardcoded
    credential assignment inside a sensitive IaC resource block, or
    None.

    Runs only on IaC files and only inside a sensitive block, so a
    password in an unrelated resource is not promoted. Placeholder
    values (`changeme`, `${var...}` interpolations, `var.`/`local.`
    references, masked `***`) stay clean, exactly like the config
    heuristic. Known patterns still win on lines that are not
    credential assignments (a bare AWS key in a .tf file is reported
    under its pattern name, not here)."""
    if not _is_iac_file(filename):
        return None
    if not _iac_resource_sensitive(resource_type):
        return None
    stripped = line.strip()
    if not stripped or stripped[0] in "#;/":
        return None
    m = _IAC_ASSIGN_RE.match(stripped)
    if not m:
        return None
    key, value = m.group(1), m.group(2)
    if not _iac_key_is_credential(key):
        return None
    lowered = value.lower()
    if (len(value) < 4 or lowered in _CONFIG_PLACEHOLDERS
            or lowered.startswith("${") or lowered.startswith("<")
            or value.startswith(_IAC_REFERENCE_PREFIXES)
            or set(value) <= set("*x")):
        return None
    return "IaC Credential", "HIGH", value


def _mask(secret: str) -> str:
    secret = secret.strip()
    if len(secret) <= 8:
        return secret[:2] + "****"
    return f"{secret[:4]}...{secret[-2:]} (len {len(secret)})"


BASELINE_FILENAME = ".guardx-baseline"


def _finding_hash(rel_path: str, finding_type: str, secret: str) -> str:
    """Stable identity for one finding, for baseline suppression.

    The line number is deliberately excluded, so a finding stays
    suppressed when surrounding lines are added or removed. The raw
    secret never goes into the baseline file — only its SHA-256, so a
    committed baseline does not leak the secret it acknowledges.
    """
    payload = f"{rel_path}\0{finding_type}\0{secret}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _load_baseline(baseline_path: str) -> set:
    """Return the set of finding hashes in a baseline file.

    One SHA-256 hex digest per line; blank lines, `#` comments, and
    malformed lines are ignored so a hand-edited baseline cannot break
    a scan.
    """
    try:
        with open(baseline_path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError:
        return set()
    hashes = set()
    for raw in lines:
        token = raw.strip().lower()
        if not token or token.startswith("#"):
            continue
        if re.fullmatch(r"[0-9a-f]{64}", token):
            hashes.add(token)
    return hashes


CONFIG_FILENAME = ".guardx.toml"


def _strip_config_comment(line: str) -> str:
    """Strip a trailing `#` comment outside quotes from one config line."""
    in_single = in_double = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:i]
    return line


_CONFIG_NUMBER_RE = re.compile(r"^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")


def _parse_config_value(raw: str):
    """Parse one TOML scalar (or single-line string array) from the
    `.guardx.toml` subset; returns (value, error). Strings use JSON
    decoding for double-quoted values (TOML basic-string escapes are a
    subset of JSON's), single-quoted literals are taken verbatim."""
    raw = raw.strip()
    if not raw:
        return None, "empty value"
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return [], None
        items = []
        for part in inner.split(","):
            value, error = _parse_config_value(part)
            if error is not None:
                return None, error
            if not isinstance(value, str):
                return None, "array items must be strings"
            items.append(value)
        return items, None
    if raw in ("true", "false"):
        return raw == "true", None
    if raw.startswith('"'):
        try:
            return json.loads(raw), None
        except json.JSONDecodeError:
            return None, f"invalid string: {raw}"
    if raw.startswith("'"):
        m = re.fullmatch(r"'([^']*)'", raw)
        if m:
            return m.group(1), None
        return None, f"invalid string: {raw}"
    if _CONFIG_NUMBER_RE.match(raw):
        try:
            return (
                float(raw) if any(c in raw for c in ".eE") else int(raw)
            ), None
        except ValueError:
            return None, f"invalid number: {raw}"
    return None, f"unsupported value: {raw}"


def _parse_config_text(text: str):
    """Parse the `.guardx.toml` subset into {section: {key: value}}.

    Only `[scan_secrets]` is honoured; other sections parse but are
    ignored, so a config written for a newer GuardX still loads. A
    malformed line is an error — a silently half-read config is worse
    than a loud one in CI. Returns (sections, error)."""
    sections = {}
    current = None
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = _strip_config_comment(raw_line).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip()
            if not name or any(c in name for c in ". "):
                return None, (
                    f"line {lineno}: invalid section header: "
                    f"{raw_line.strip()}"
                )
            current = sections.setdefault(name, {})
            continue
        if current is None:
            return None, (
                f"line {lineno}: key outside any section: {raw_line.strip()}"
            )
        m = re.match(r"^([A-Za-z0-9_-]+)\s*=\s*(.+)$", line)
        if not m:
            return None, f"line {lineno}: cannot parse: {raw_line.strip()}"
        value, error = _parse_config_value(m.group(2))
        if error is not None:
            return None, f"line {lineno}: {error}"
        current[m.group(1)] = value
    return sections, None


def _load_scan_config(scan_root: str, config_arg: str | None):
    """Resolve the `.guardx.toml` for a scan.

    An explicit `config=` path wins; otherwise a `.guardx.toml` at the
    scan root is auto-discovered (a missing file simply means no
    config). Returns (settings, error): settings carries the config
    file path (or None), the effective `exclude` patterns, the
    `entropy_threshold`, and the `baseline` path (resolved relative to
    the config file's directory). Unknown keys are ignored so a config
    written for a newer GuardX still loads."""
    config_path = None
    if config_arg is not None:
        if not os.path.isfile(config_arg):
            return None, f"config does not exist: {config_arg}"
        config_path = os.path.abspath(config_arg)
    else:
        candidate = os.path.join(scan_root, CONFIG_FILENAME)
        if os.path.isfile(candidate):
            config_path = candidate
    settings = {
        "path": config_path,
        "exclude": [],
        "entropy_threshold": ENTROPY_THRESHOLD,
        "baseline": None,
        "max_file_bytes": MAX_FILE_BYTES,
    }
    if config_path is None:
        return settings, None
    try:
        with open(config_path, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        return None, f"cannot read config {config_path}: {exc}"
    sections, error = _parse_config_text(text)
    if error is not None:
        return None, (
            f"invalid config {os.path.basename(config_path)}: {error}"
        )
    section = sections.get("scan_secrets", {})
    if "exclude" in section:
        raw = section["exclude"]
        if isinstance(raw, str):
            settings["exclude"] = _parse_exclude(raw)
        elif isinstance(raw, list) and all(
            isinstance(item, str) for item in raw
        ):
            settings["exclude"] = [p.strip() for p in raw if p.strip()]
        else:
            return None, (
                f"invalid config {os.path.basename(config_path)}: "
                "exclude must be a string or a list of strings"
            )
    if "entropy_threshold" in section:
        raw = section["entropy_threshold"]
        if (
            isinstance(raw, bool)
            or not isinstance(raw, (int, float))
            or not 0 < raw <= 8
        ):
            return None, (
                f"invalid config {os.path.basename(config_path)}: "
                "entropy_threshold must be a number between 0 and 8"
            )
        settings["entropy_threshold"] = float(raw)
    if "baseline" in section:
        raw = section["baseline"]
        if not isinstance(raw, str) or not raw.strip():
            return None, (
                f"invalid config {os.path.basename(config_path)}: "
                "baseline must be a file path"
            )
        settings["baseline"] = (
            raw
            if os.path.isabs(raw)
            else os.path.join(os.path.dirname(config_path), raw)
        )
    if "max_file_bytes" in section:
        raw = section["max_file_bytes"]
        if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
            return None, (
                f"invalid config {os.path.basename(config_path)}: "
                "max_file_bytes must be a positive integer"
            )
        settings["max_file_bytes"] = raw
    return settings, None


def _per_file_counts(findings) -> dict:
    """Return {file: finding count} for a findings list, sorted by count
    descending (most-affected file first) with filename as tie-break, so
    triage starts where the findings cluster."""
    counts = Counter(f["file"] for f in findings)
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def _unique_secret_files(findings) -> list:
    """Return one record per distinct secret value: masked preview, type,
    severity, the sorted files it appears in, and its finding count.

    Grouping is on the raw value (never the masked preview) so two
    secrets that mask identically still list separately. The type and
    severity come from the first occurrence — a value reported under
    different types in different files keeps its first one. Sorted by
    finding count descending (the most widely copied secret first),
    then masked preview, so the order is deterministic."""
    grouped = {}
    for f in findings:
        entry = grouped.setdefault(
            f["secret"],
            {"type": f["type"], "severity": f["severity"],
             "files": set(), "count": 0},
        )
        entry["files"].add(f["file"])
        entry["count"] += 1
    records = [
        {
            "match": _mask(secret),
            "type": entry["type"],
            "severity": entry["severity"],
            "files": sorted(entry["files"]),
            "findings": entry["count"],
        }
        for secret, entry in grouped.items()
    ]
    return sorted(records, key=lambda r: (-r["findings"], r["match"]))


def _report_json(path, scanned, findings, unique, sev_counts, suppressed=0,
                 since=None, history=None, skipped_large=0, config=None,
                 duration_seconds=None, fail_on=None, verdict=None):
    """Build the machine-readable `scan_secrets` report dict.

    Finding previews are masked with the same `_mask()` used by the text
    report, so the JSON is safe to store in CI logs. History-scan
    findings carry their commit short-SHA, and a history run adds a
    `history` object with the commit count and truncation flag.
    Files skipped for exceeding `MAX_FILE_BYTES` are counted as
    `skipped_large_files` (0 when none were skipped). When the caller
    passes `duration_seconds` (seconds the collection phase took,
    rounded to 3 decimals), it rides along as `duration_seconds` so a
    slow CI scan can be profiled per run. When the caller passes a
    severity gate (`fail_on` + `verdict`), both ride along so a
    pipeline can read the gate outcome without parsing text.
    """
    report = {
        "tool": "scan_secrets",
        "path": path,
        "files_scanned": scanned,
        "skipped_large_files": skipped_large,
        "findings_count": len(findings),
        "unique_secrets": unique,
        "severity_counts": dict(sev_counts),
        "per_file_counts": _per_file_counts(findings),
        "unique_secret_files": _unique_secret_files(findings),
        "suppressed_count": suppressed,
        "findings": [
            {
                "file": f["file"],
                "line": f["line"],
                "lines": list(f["lines"]),
                "type": f["type"],
                "severity": f["severity"],
                "match": _mask(f["secret"]),
                **({"commit": f["commit"]} if "commit" in f else {}),
            }
            for f in findings
        ],
    }
    if since is not None:
        report["since"] = since
    if history is not None:
        report["history"] = history
    if duration_seconds is not None:
        report["duration_seconds"] = duration_seconds
    if fail_on is not None:
        report["fail_on"] = fail_on
        report["verdict"] = verdict
    if config is not None:
        report["config"] = {
            "path": config["path"],
            "exclude": config["exclude"],
            "entropy_threshold": config["entropy_threshold"],
            "baseline": config["baseline"],
            "max_file_bytes": config["max_file_bytes"],
        }
    return report


_SARIF_LEVELS = {"HIGH": "error", "MED": "warning", "LOW": "note"}

# SARIF levels for dependency findings, whose CVSS bands are wider than
# the secret scanner's HIGH/MED/LOW: CRITICAL joins HIGH at `error`,
# MEDIUM is `warning`, and LOW plus unscored (UNKNOWN) findings are
# `note` — the lowest band a SARIF consumer can filter on.
_DEP_SARIF_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "UNKNOWN": "note",
}


def _report_sarif(path, scan_root, scanned, findings, unique, sev_counts,
                  suppressed=0, since=None, history=None, skipped_large=0,
                  config=None, duration_seconds=None, fail_on=None,
                  verdict=None):
    """Build the SARIF 2.1.0 report dict for a `scan_secrets` run.

    One rule per distinct finding type (first-seen order), one result
    per finding: HIGH maps to `error`, MED to `warning`, LOW to `note`
    — the same banding the Xploit SARIF output uses. Previews are
    masked with the same `_mask()` as the text report, locations use
    paths relative to the scan root, and history findings carry their
    commit short-SHA in `properties`. Run-level counts (files scanned,
    unique secrets, suppressed, skipped large files) ride along in
    `properties` so a CI consumer sees coverage, not just findings.
    When the caller passes `duration_seconds`, it rides along as
    `durationSeconds` in the same properties block. When the caller
    passes a severity gate (`fail_on` + `verdict`), both ride along as
    `failOn` and `verdict` in the same properties block.
    """
    rules = []
    seen_types = {}
    for f in findings:
        if f["type"] not in seen_types:
            seen_types[f["type"]] = f["severity"]
    for ftype, severity in seen_types.items():
        rules.append({
            "id": ftype,
            "shortDescription": {"text": ftype},
            "defaultConfiguration": {"level": _SARIF_LEVELS[severity]},
        })
    results = []
    for f in findings:
        result = {
            "ruleId": f["type"],
            "level": _SARIF_LEVELS[f["severity"]],
            "message": {"text": f"{f['type']}: {_mask(f['secret'])}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": os.path.relpath(f["file"], scan_root),
                    },
                    "region": {"startLine": f["line"]},
                },
            }],
        }
        if "commit" in f:
            result["properties"] = {"commit": f["commit"]}
        if len(f["lines"]) > 1:
            # The same secret on several lines is one result; list
            # every line so the extra occurrences are not lost.
            result.setdefault("properties", {})["lines"] = list(f["lines"])
        results.append(result)
    run = {
        "tool": {
            "driver": {
                "name": "GuardX",
                "informationUri": "https://github.com/harshzagade/Guardx-mcp",
                "rules": rules,
            },
        },
        "results": results,
        "properties": {
            "filesScanned": scanned,
            "findingsCount": len(findings),
            "uniqueSecrets": unique,
            "suppressedCount": suppressed,
            "skippedLargeFiles": skipped_large,
        },
    }
    if since is not None:
        run["properties"]["since"] = since
    if history is not None:
        run["properties"]["history"] = history
    if duration_seconds is not None:
        run["properties"]["durationSeconds"] = duration_seconds
    if fail_on is not None:
        run["properties"]["failOn"] = fail_on
        run["properties"]["verdict"] = verdict
    if config is not None:
        run["properties"]["config"] = os.path.relpath(
            config["path"], scan_root
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def _report_json_dependencies(path, findings, checked,
                               vulnerable_packages, ecosystems,
                               cache_hits=0, lookups_failed=0,
                               min_severity=None, filtered_out=0):
    """Build the JSON report dict for an `audit_dependencies` run.

    Mirrors the `scan_secrets` JSON mode: a machine-readable report
    for CI pipelines, with the findings passed through unchanged (each
    finding is a dict with keys: name, version, ecosystem, id, label,
    score, summary, aliases, guidance, fixed). The severity floor and
    hidden count ride along only when a `min_severity` filter is in
    effect, and the per-package worst-severity rollup only when at
    least one finding survived the filter.
    """
    report: dict = {
        "tool": "audit_dependencies",
        "path": path,
        "ecosystems": list(ecosystems),
        "dependencies_checked": checked,
        "vulnerable_packages": vulnerable_packages,
        "cache_hits": cache_hits,
        "lookups_failed": lookups_failed,
        "findings": findings,
    }
    if min_severity is not None:
        report["min_severity"] = min_severity
        report["filtered_out"] = filtered_out
    if findings:
        worst_by_pkg: dict[str, dict] = {}
        for name, version, label, score in _worst_severity_per_package(findings):
            entry: dict = {"label": label}
            if score is not None:
                entry["score"] = score
            worst_by_pkg[f"{name}=={version}"] = entry
        report["worst_severity_by_package"] = worst_by_pkg
    return report


def _report_sarif_dependencies(path, manifest_text, findings, checked,
                               vulnerable_packages, ecosystems,
                               cache_hits=0, lookups_failed=0,
                               min_severity=None, filtered_out=0):
    """Build the SARIF 2.1.0 report dict for an `audit_dependencies` run.

    Mirrors the `scan_secrets` SARIF mode: one rule per distinct
    vulnerability id (first-seen order, each with an osv.dev help link),
    one result per (package, vulnerability) — CRITICAL/HIGH map to
    `error`, MEDIUM to `warning`, LOW/UNKNOWN to `note`. Each result
    points at the manifest file, on the line where the package is
    declared when it can be found there (line 1 otherwise), and carries
    the package, version, ecosystem, aliases, CVSS score and
    fixed-version guidance in `properties`. Run-level counts
    (dependencies checked, vulnerable packages, ecosystems, OSV cache
    hits, failed lookups) ride along in `properties`, plus the severity
    floor and hidden count when a `min_severity` filter is in effect.
    Each finding is a dict with keys: name, version, ecosystem, id,
    label, score, summary, aliases, guidance, fixed.
    When *findings* is non-empty, run ``properties`` also carries a
    ``worstSeverityByPackage`` dict mapping ``"name==version"`` to
    ``{"label": label}`` (plus ``"score": score`` when scored).
    """
    lines = manifest_text.splitlines()

    def _decl_line(name):
        for i, line in enumerate(lines, 1):
            if name in line:
                return i
        return 1

    rules = []
    seen_ids = {}
    for f in findings:
        if f["id"] not in seen_ids:
            seen_ids[f["id"]] = f
    for vid, f in seen_ids.items():
        rules.append({
            "id": vid,
            "shortDescription": {
                "text": f"{vid}: {f['summary']}" if f["summary"] else vid,
            },
            "defaultConfiguration": {
                "level": _DEP_SARIF_LEVELS[f["label"]],
            },
            "helpUri": f"https://osv.dev/vulnerability/{vid}",
        })
    results = []
    for f in findings:
        tag = f" [{f['label']}" + (
            f" {f['score']:g}]" if f["score"] is not None else "]"
        )
        message = f"{f['name']}=={f['version']}{tag}"
        if f["summary"]:
            message += f": {f['summary']}"
        if f["guidance"]:
            message += f" — {f['guidance']}"
        result = {
            "ruleId": f["id"],
            "level": _DEP_SARIF_LEVELS[f["label"]],
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": os.path.basename(path)},
                    "region": {"startLine": _decl_line(f["name"])},
                },
            }],
            "properties": {
                "package": f["name"],
                "version": f["version"],
                "ecosystem": f["ecosystem"],
                "aliases": list(f["aliases"]),
            },
        }
        if f["score"] is not None:
            result["properties"]["cvssScore"] = f["score"]
        if f["fixed"]:
            result["properties"]["fixedVersion"] = f["fixed"]
        results.append(result)
    properties = {
        "dependenciesChecked": checked,
        "vulnerablePackages": vulnerable_packages,
        "ecosystems": list(ecosystems),
        "cacheHits": cache_hits,
        "lookupsFailed": lookups_failed,
    }
    if min_severity is not None:
        properties["minSeverity"] = min_severity
        properties["filteredOut"] = filtered_out
    if findings:
        worst = _worst_severity_per_package(findings)
        wsbp = {}
        for name, version, label, score in worst:
            entry: dict = {"label": label}
            if score is not None:
                entry["score"] = score
            wsbp[f"{name}=={version}"] = entry
        properties["worstSeverityByPackage"] = wsbp
    run = {
        "tool": {
            "driver": {
                "name": "GuardX",
                "informationUri": "https://github.com/harshzagade/Guardx-mcp",
                "rules": rules,
            },
        },
        "results": results,
        "properties": properties,
    }
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }


def _parse_since_timestamp(value: str) -> float | None:
    """Parse a `since` value as a timestamp, or return None.

    Accepts ISO dates/datetimes (``2026-10-01``, ``2026-10-01T09:30:00``,
    trailing ``Z`` included) and plain epoch seconds. A naive datetime is
    read in local time, matching how file mtimes are reported.
    """
    text = value.strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    try:
        parsed = datetime.fromisoformat(text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return None
    return parsed.timestamp()


def _git_repo_root(start: str) -> str | None:
    """Return the git repository root containing `start`, or None."""
    try:
        proc = subprocess.run(
            ["git", "-C", start, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def _git_changed_files(repo_root: str, since: str) -> set[str] | None:
    """Return repo-relative paths changed since a git ref, or None.

    ``git diff --name-only <ref>`` compares the ref against the worktree,
    so staged and unstaged edits both count; untracked files (new files
    are exactly what an incremental scan must not miss) are added via
    ``git ls-files --others``. Returns None when the ref does not
    resolve, so the caller can fall back to timestamp parsing.
    """
    try:
        diff = subprocess.run(
            ["git", "-C", repo_root, "diff", "--name-only", since],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if diff.returncode != 0:
        return None
    changed = {line.strip() for line in diff.stdout.splitlines() if line.strip()}
    try:
        others = subprocess.run(
            ["git", "-C", repo_root, "ls-files", "--others", "--exclude-standard"],
            capture_output=True, text=True, timeout=30,
        )
        if others.returncode == 0:
            changed.update(line.strip() for line in others.stdout.splitlines() if line.strip())
    except (OSError, subprocess.TimeoutExpired):
        pass
    return changed


def _resolve_since(scan_root: str, since: str):
    """Resolve a `since` value to ("git", changed_paths) or ("mtime", ts).

    A value that resolves as a git ref in the scan path's repository wins;
    otherwise a parseable date/timestamp selects files by mtime. Returns
    (None, None, error_message) when the value is neither.
    """
    repo_root = _git_repo_root(scan_root)
    if repo_root is not None:
        changed = _git_changed_files(repo_root, since)
        if changed is not None:
            return "git", (repo_root, changed), None
    ts = _parse_since_timestamp(since)
    if ts is not None:
        return "mtime", ts, None
    return None, None, (
        f"since must be a git ref resolvable in this repository or a "
        f"date/timestamp, got: {since}"
    )


MAX_HISTORY_COMMITS = 500  # history scans stop here; the header says so


def _scan_history(repo_root: str, pathspec: str, max_commits: int, on_diff_line):
    """Stream `git log -p` for `pathspec` and call
    `on_diff_line(commit, file, new_lineno, content, is_added)` for
    every added (`+`) and context (` `) line, newest commit first.

    Commit boundaries come from `--format=COMMIT %H`, file boundaries
    from `diff --git` headers, and new-file line numbers from hunk
    headers, so a huge history never lands in memory whole. Returns
    (commits_scanned, files_seen, truncated, error): `files_seen` is
    the set of repo-relative files with diffs, `truncated` is True
    when the log was cut at `max_commits`, and `error` names the
    failure when git is unavailable or the log command fails. Stops
    early when the callback returns False (e.g. the caller hit
    `max_findings`). C-quoted paths (spaces, non-ASCII names) are
    unquoted only at the outer level, so an exotic filename may
    misparse — the finding still names the file git printed.
    """
    try:
        proc = subprocess.Popen(
            ["git", "-C", repo_root, "log", "-p",
             "--format=COMMIT %H", "--no-ext-diff", "--", pathspec],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, errors="replace",
        )
    except OSError as exc:
        return 0, set(), False, f"git log failed: {exc}"
    commits = 0
    truncated = False
    files_seen: set[str] = set()
    commit = None
    cur_file = None
    new_lineno = 0
    in_hunk = False
    try:
        assert proc.stdout is not None
        for raw in proc.stdout:
            line = raw.rstrip("\n")
            if line.startswith("COMMIT "):
                if commits >= max_commits:
                    truncated = True
                    break
                parts = line.split(None, 1)
                commit = parts[1].strip()[:7] if len(parts) > 1 else "?"
                commits += 1
                cur_file = None
                in_hunk = False
                continue
            if commit is None:
                continue
            if line.startswith("diff --git "):
                m = re.match(r"^diff --git a/(.*) b/(.*)$", line)
                if m is not None:
                    cur_file = m.group(2)
                    if cur_file.startswith('"') and cur_file.endswith('"'):
                        cur_file = cur_file[1:-1]
                    files_seen.add(cur_file)
                else:
                    cur_file = None
                in_hunk = False
                continue
            if cur_file is None:
                continue
            if line.startswith("@@ "):
                m = re.search(r"\+(\d+)(?:,\d+)? @@", line)
                new_lineno = int(m.group(1)) if m else 1
                in_hunk = True
                continue
            if not in_hunk:
                continue
            if line.startswith("Binary files "):
                in_hunk = False
                continue
            if line.startswith("+++ ") or line.startswith("--- "):
                continue
            if line.startswith("+"):
                if on_diff_line(commit, cur_file, new_lineno, line[1:], True) is False:
                    break
                new_lineno += 1
            elif line.startswith(" "):
                on_diff_line(commit, cur_file, new_lineno, line[1:], False)
                new_lineno += 1
            # "-" lines (removals) never advance the new-file line number.
    finally:
        try:
            proc.kill()
        except OSError:
            pass
        proc.wait()
    if proc.returncode not in (0, None) and commits == 0:
        err = ""
        try:
            err = (proc.stderr.read() or "").strip()
        except OSError:
            pass
        return 0, set(), False, f"git log failed: {err or proc.returncode}"
    return commits, files_seen, truncated, None


def _collect_secret_findings(path, scan_root, max_findings,
                             exclude_patterns, baseline_hashes, since,
                             history, entropy_threshold, max_file_bytes=None):
    """Run the secret-scan collection phase shared by `scan_secrets`
    and `generate_baseline`: file collection (working tree or git
    history), incremental-scan filtering, and the per-line matching
    loop.

    Returns (data, error): data carries the findings list plus the
    scan counters (scanned, skipped_large, suppressed, sev_counts,
    history_info); error is a plain message string, or None.
    Findings carry a `rel` field (path relative to the scan root)
    so callers can recompute the baseline hash exactly as `_record`
    did."""
    files = []
    if history:
        # No working-tree file collection: the history branch streams
        # `git log -p` instead.
        pass
    elif os.path.isfile(path):
        # A single file still honours a .gitignore at its own directory.
        patterns = _load_gitignore(scan_root)
        base = os.path.basename(path)
        if not _gitignore_ignored(patterns, base, False) and not _excluded(
            exclude_patterns, base
        ):
            files = [path]
    else:
        patterns = _load_gitignore(scan_root)
        for root, dirs, names in os.walk(path):
            dirs[:] = [
                d
                for d in dirs
                if d not in IGNORE_DIRS
                and not _gitignore_ignored(
                    patterns,
                    os.path.relpath(os.path.join(root, d), scan_root),
                    True,
                )
                and not _excluded(
                    exclude_patterns,
                    os.path.relpath(os.path.join(root, d), scan_root),
                )
            ]
            for n in names:
                if os.path.splitext(n)[1].lower() in SKIP_EXTS:
                    continue
                rel = os.path.relpath(os.path.join(root, n), scan_root)
                if rel in (BASELINE_FILENAME, CONFIG_FILENAME):
                    continue
                if _gitignore_ignored(patterns, rel, False):
                    continue
                if _excluded(exclude_patterns, rel):
                    continue
                files.append(os.path.join(root, n))

    if since is not None:
        mode, value, since_error = _resolve_since(scan_root, since)
        if since_error is not None:
            return None, since_error
        if mode == "git":
            repo_root, changed = value
            files = [
                fp for fp in files
                if os.path.relpath(fp, repo_root) in changed
            ]
        else:
            kept = []
            for fp in files:
                try:
                    if os.path.getmtime(fp) > value:
                        kept.append(fp)
                except OSError:
                    continue
            files = kept

    findings = []
    sev_counts = {"HIGH": 0, "MED": 0, "LOW": 0}
    suppressed = 0
    scanned = 0
    skipped_large = 0
    history_info = None

    def _record(hit, fp, lineno, commit=None):
        """Append one matched line as a finding (baseline-suppressed
        findings only bump the counter). Shared by the working-tree
        loop and the history branch so both apply the same
        suppression, severity counts, and finding shape; history
        findings additionally carry their commit short-SHA.

        The same secret pasted on several lines of one file is one
        finding, not one per line: a repeat (same file, type and
        secret — and the same commit in history mode) folds its line
        number into the existing finding's `lines` list, so a key
        pasted ten times is one finding to rotate, listed with all
        its line numbers. `line` stays the first line, so existing
        consumers keep working.

        Returns True when a new finding was appended, False when the
        hit folded into an existing finding or was baseline-suppressed
        — so callers stop at `max_findings` only when a *new* finding
        reaches the cap, not when a duplicate line of an existing one
        does."""
        nonlocal suppressed
        name, severity, secret = hit
        rel = os.path.relpath(fp, scan_root)
        if _finding_hash(rel, name, secret) in baseline_hashes:
            suppressed += 1
            return False
        for existing in findings:
            if (existing["rel"] == rel and existing["type"] == name
                    and existing["secret"] == secret
                    and existing.get("commit") == commit):
                if lineno not in existing["lines"]:
                    existing["lines"].append(lineno)
                return False
        sev_counts[severity] += 1
        finding = {
            "file": fp,
            "line": lineno,
            "lines": [lineno],
            "type": name,
            "severity": severity,
            "secret": secret,
            "rel": rel,
        }
        if commit is not None:
            finding["commit"] = commit
        findings.append(finding)
        return True

    if history:
        repo_root = _git_repo_root(scan_root)
        if repo_root is None:
            return None, "history scan needs a git repository"
        pathspec = os.path.relpath(os.path.abspath(path), repo_root)
        # IaC block context for the current diff: reset whenever the
        # commit or the file changes, since one commit's hunk window
        # says nothing about the next commit's block context.
        hist_state = {"commit": None, "file": None, "resource": None, "depth": 0}

        def _on_diff_line(commit, rel_file, lineno, content, is_added):
            if _excluded(exclude_patterns, rel_file):
                return True
            if os.path.splitext(rel_file)[1].lower() in SKIP_EXTS:
                return True
            if hist_state["commit"] != commit or hist_state["file"] != rel_file:
                hist_state["commit"] = commit
                hist_state["file"] = rel_file
                hist_state["resource"] = (
                    "tfvars"
                    if os.path.splitext(rel_file)[1].lower() == ".tfvars"
                    else None
                )
                hist_state["depth"] = 0
            fp = os.path.join(repo_root, rel_file)
            if _is_iac_file(fp):
                declared = _iac_resource_type(content)
                if declared is not None:
                    hist_state["resource"] = declared
                    hist_state["depth"] = content.count("{") - content.count("}")
                elif hist_state["resource"] is not None and hist_state["depth"] > 0:
                    hist_state["depth"] += content.count("{") - content.count("}")
                    if hist_state["depth"] <= 0:
                        hist_state["resource"] = None
                        hist_state["depth"] = 0
            if not is_added:
                return True
            iac_hit = _iac_credential_hit(content, fp, hist_state["resource"])
            hit = (iac_hit or _match_line(content)
                   or _config_credential_hit(content, fp)
                   or _entropy_hit(content, entropy_threshold))
            if hit:
                added = _record(hit, fp, lineno, commit)
                if added and len(findings) >= max_findings:
                    return False
            return True

        commits_scanned, files_seen, truncated, history_error = _scan_history(
            repo_root, pathspec, MAX_HISTORY_COMMITS, _on_diff_line
        )
        if history_error is not None:
            return None, history_error
        scanned = len(files_seen)
        history_info = {
            "commits_scanned": commits_scanned,
            "truncated": truncated,
        }
    else:
        _skip_limit = max_file_bytes if max_file_bytes is not None else MAX_FILE_BYTES
        for fp in files:
            try:
                if os.path.getsize(fp) > _skip_limit:
                    skipped_large += 1
                    continue
                with open(fp, "r", encoding="utf-8", errors="ignore") as fh:
                    lines = fh.readlines()
            except (OSError, UnicodeError):
                continue
            scanned += 1

            # IaC block context for this file: the resource type currently
            # open (Terraform: brace-tracked; CFN/ARM: until the next Type;
            # .tfvars: the whole file, since it holds deployment values).
            iac_resource = None
            iac_depth = 0
            if os.path.splitext(fp)[1].lower() == ".tfvars":
                iac_resource = "tfvars"
            for lineno, line in enumerate(lines, start=1):
                if _is_iac_file(fp):
                    declared = _iac_resource_type(line)
                    if declared is not None:
                        iac_resource = declared
                        iac_depth = line.count("{") - line.count("}")
                    elif iac_resource is not None and iac_depth > 0:
                        iac_depth += line.count("{") - line.count("}")
                        if iac_depth <= 0:
                            iac_resource = None
                            iac_depth = 0
                iac_hit = _iac_credential_hit(line, fp, iac_resource)
                hit = (iac_hit or _match_line(line)
                       or _config_credential_hit(line, fp)
                       or _entropy_hit(line, entropy_threshold))
                if hit:
                    added = _record(hit, fp, lineno)
                    if added and len(findings) >= max_findings:
                        break
            if len(findings) >= max_findings:
                break

    return {
        "findings": findings,
        "scanned": scanned,
        "skipped_large": skipped_large,
        "suppressed": suppressed,
        "sev_counts": sev_counts,
        "history_info": history_info,
    }, None


@mcp.tool()
def scan_secrets(
    path: str,
    max_findings: int = 200,
    exclude: str | None = None,
    json_output: bool = False,
    sarif_output: bool = False,
    baseline: str | None = None,
    since: str | None = None,
    history: bool = False,
    config: str | None = None,
    entropy_threshold: float | None = None,
    fail_on: str | None = None,
    max_file_bytes: int | None = None,
) -> str:
    """Scan a file or directory for hardcoded secrets and credentials.

    Args:
        path: File or directory to scan.
        max_findings: Stop after this many findings (default 200).
        exclude: Optional comma-separated glob patterns for noisy paths
            (e.g. `"*.min.js,fixtures/*"`); matching files and directories
            are skipped on top of `.gitignore` and the built-in ignore dirs.
        json_output: Return the report as machine-readable JSON instead of
            human-readable text (for CI pipelines). The JSON object carries
            the path, files scanned, finding count, unique-secrets count,
            per-severity counts, per-file finding counts, and a findings array of
            {file, line, lines, type, severity, match} — previews are masked
            exactly like the text report. Errors are returned as
            {"error": ...} objects instead of plain "Error: ..." strings.
        sarif_output: Return the report as SARIF 2.1.0 JSON instead of
            human-readable text (for GitHub code scanning and other
            SARIF consumers). One rule per finding type, one result per
            finding with file, line, masked match and severity
            (HIGH→error, MED→warning, LOW→note); run properties carry
            the scan counts. Cannot be combined with `json_output`.
        baseline: Optional path to a baseline file. When omitted, a
            `.guardx-baseline` file at the scan root (or next to a
            single scanned file) is auto-discovered and applied. Each
            line holds the SHA-256 hash of one acknowledged finding
            (see `_finding_hash`); matching findings are suppressed
            from the report and counted as "Suppressed" (and as
            `suppressed_count` in JSON output) so CI runs stay green
            on reviewed false positives without hiding new findings.
            An explicitly given baseline path that does not exist is
            an error; a missing auto-discovered file simply means no
            suppression.
        since: Optional incremental-scan selector. A git ref (e.g.
            `"HEAD~1"`, `"main"`, a commit SHA) scans only files
            changed since that ref in the scan path's repository —
            staged/unstaged edits plus untracked files — so CI runs on
            large repos stay fast. A date/timestamp (e.g.
            `"2026-10-01"`, an ISO datetime, or epoch seconds) scans
            only files modified after that time. Anything else is an
            error. Unchanged files are not counted as scanned.
        history: Scan the git history instead of the working tree:
            added lines in `git log -p` for the path, so a secret that
            was committed and later removed is still found (it stays
            in history until the history itself is rewritten). Each
            finding names its commit short-SHA; the header reports
            how many commits were scanned (capped at 500, newest
            first — the header says so when the cap cuts the log).
            `.gitignore` is deliberately NOT applied here — a file
            committed and later ignored is exactly what this mode is
            for — but `exclude` patterns still skip files, and the
            baseline still suppresses acknowledged findings. Rejects
            `since=` (the two modes select different inputs).
        config: Optional path to a `.guardx.toml` config file. When
            omitted, a `.guardx.toml` at the scan root is auto-discovered
            (a missing file simply means no config). The `[scan_secrets]`
            section holds repo-level defaults — `exclude` (a
            comma-separated string or a list of strings),
            `entropy_threshold` (a number between 0 and 8), `baseline`
            (a path, resolved relative to the config file's directory),
            and `max_file_bytes` (a positive integer byte limit for the
            large-file skip) — so CI runs stop repeating the same flags.
            Explicit `exclude=` / `baseline=` / `entropy_threshold=` /
            `max_file_bytes=` arguments always win over the config. A
            malformed config is an error; unknown keys and sections are
            ignored.
        entropy_threshold: Optional Shannon-entropy bar for the
            high-entropy heuristic, a number between 0 (exclusive) and 8
            (default 4.0). Noisy codebases can raise it (e.g. `4.5`) so
            borderline strings stop flagging, or lower it (e.g. `3.0`) to
            catch shorter, less random tokens. An explicit value always
            wins over the config file; an invalid value is an error
            naming the valid range.
        fail_on: Optional severity gate for CI ("HIGH", "MEDIUM"/"MED",
            or "LOW", any case). When set, the report carries a
            verdict: FAIL when any finding is at or above the gate,
            PASS otherwise — a `Verdict: FAIL — N finding(s) at or
            above HIGH` line in the text header (or `Verdict: PASS —
            no findings at or above HIGH`), `fail_on` + `verdict`
            fields in JSON output, and `failOn` + `verdict` in SARIF
            run properties. A pipeline should treat FAIL as a failing
            gate (grep the text for `Verdict: FAIL`, or read the JSON
            `verdict` field) rather than grepping for findings. An
            invalid value is an error naming the valid values;
            CRITICAL is not accepted — no scan finding is ever graded
            CRITICAL, so it would be a gate that can never fire.
        max_file_bytes: Optional byte limit for the large-file skip
            (default 1_000_000, i.e. 1 MB). Files larger than this
            limit are skipped unread and counted in the header as
            "Skipped (over N MB)"; the effective limit is reflected in
            the JSON/SARIF `config` object so a CI consumer can tell
            what threshold applied. An explicit value always wins over
            the config file. Must be a positive integer; an invalid
            value is an error.

    Returns:
        A report of likely secrets with file, line number, type, and a
        masked preview. The same secret pasted on several lines of one
        file is a single finding listing every line number (in text as
        `file:1, 4, 9`, in JSON as a `lines` array, in SARIF as a
        `lines` property), so a key committed ten times in one file is
        one finding to rotate, not ten. Values are masked so the report
        is safe to share.
        The header carries per-severity counts plus a "Unique secrets"
        count — the number of distinct secret values across the whole
        scan, so a key committed in twelve files shows as one unique
        secret rather than twelve independent findings — and a "Scan
        duration" line (seconds, 3 decimals; also `duration_seconds`
        in JSON output and `durationSeconds` in SARIF run properties)
        so a slow CI scan can be profiled per run. Files over the
        effective byte limit (default 1 MB, tunable via `max_file_bytes=`
        or `max_file_bytes` in `.guardx.toml`) are skipped unread, and
        the header reports how many were skipped (mirrored as
        `skipped_large_files` in JSON output) so a huge vendored file
        is never mistaken for scanned. When findings
        exist, the header also lists per-file finding counts
        ("Per-file findings"), most-affected file first, so triage can
        start where the findings cluster without counting the detail
        section by hand; the same map appears as `per_file_counts` in
        JSON output. A "Unique secrets by file" list follows it, mapping
        each distinct secret value (masked preview) to the files it
        appears in with its finding count — so a key copied across
        twelve files is one line to rotate, not twelve — mirrored as
        `unique_secret_files` in JSON output. Lines no known pattern matches are also checked
        for long high-entropy quoted strings (at least 20 characters,
        Shannon entropy at least 4.0 bits/char), reported as LOW
        "High-Entropy String" findings — a catch for custom token
        formats; plain English and pure hex hashes stay below the
        threshold. The bar defaults to 4.0 bits/char and is tunable per
        run with `entropy_threshold=` (or repo-wide in `.guardx.toml`). When scanning a directory, a `.gitignore` at the
        scan root is honoured (basename/dir/negation patterns); ignored
        paths are not counted as scanned. In infrastructure-as-code
        files (Terraform `.tf`, `.tfvars`, CloudFormation/ARM
        `.json`/`.yaml`), a credential assignment inside a sensitive
        resource block (e.g. `aws_db_instance`, `AWS::RDS::DBInstance`,
        `Microsoft.Sql/servers`) is reported as a HIGH "IaC Credential"
        finding; the same assignment outside a sensitive block is left
        to the generic/config heuristics, and placeholder values and
        `var.`/`local.` references stay clean.
    """
    if not os.path.exists(path):
        if json_output:
            return json.dumps({"tool": "scan_secrets", "path": path,
                               "error": f"path does not exist: {path}"})
        return f"Error: path does not exist: {path}"

    if history and since is not None:
        error = "history and since cannot be combined: history scans the git log, since selects working-tree files"
        if json_output:
            return json.dumps({"tool": "scan_secrets", "path": path,
                               "error": error})
        return f"Error: {error}"

    if json_output and sarif_output:
        return json.dumps({"tool": "scan_secrets", "path": path,
                           "error": "json_output and sarif_output cannot be "
                                    "combined: pick one report format"})

    # scan_root anchors relative paths (findings, baseline, config) for
    # every mode: a single file's own directory, otherwise the path.
    scan_root = (
        os.path.dirname(os.path.abspath(path))
        if os.path.isfile(path)
        else os.path.abspath(path)
    )

    config_settings, config_error = _load_scan_config(scan_root, config)
    if config_error is not None:
        if json_output:
            return json.dumps({"tool": "scan_secrets", "path": path,
                               "error": config_error})
        return f"Error: {config_error}"
    # Explicit arguments always win over the config file.
    exclude_patterns = (
        _parse_exclude(exclude) if exclude is not None
        else config_settings["exclude"]
    )
    entropy_threshold = (
        entropy_threshold
        if entropy_threshold is not None
        else config_settings["entropy_threshold"]
    )
    if (
        isinstance(entropy_threshold, bool)
        or not isinstance(entropy_threshold, (int, float))
        or not 0 < entropy_threshold <= 8
    ):
        error = "entropy_threshold must be a number between 0 and 8"
        if json_output:
            return json.dumps({"tool": "scan_secrets", "path": path,
                               "error": error})
        return f"Error: {error}"
    entropy_threshold = float(entropy_threshold)
    # The JSON/SARIF `config` object carries the effective settings, so
    # an explicit override is reflected there too, not just the file.
    config_settings["entropy_threshold"] = entropy_threshold
    # max_file_bytes: explicit arg wins over config; validate and write back.
    effective_max_file_bytes = (
        max_file_bytes
        if max_file_bytes is not None
        else config_settings["max_file_bytes"]
    )
    if (
        isinstance(effective_max_file_bytes, bool)
        or not isinstance(effective_max_file_bytes, int)
        or effective_max_file_bytes <= 0
    ):
        error = "max_file_bytes must be a positive integer"
        if json_output:
            return json.dumps({"tool": "scan_secrets", "path": path,
                               "error": error})
        return f"Error: {error}"
    config_settings["max_file_bytes"] = effective_max_file_bytes
    # The severity gate is validated before any scanning so a bad value
    # fails fast instead of after a full scan. CRITICAL is rejected:
    # no scan finding is ever graded CRITICAL, so it would be a gate
    # that can never fire.
    fail_label = None
    fail_rank = None
    if fail_on is not None:
        if not isinstance(fail_on, str):
            error = "fail_on must be a severity string: LOW, MEDIUM (or MED), or HIGH"
            if json_output:
                return json.dumps({"tool": "scan_secrets", "path": path,
                                   "error": error})
            return f"Error: {error}"
        label = _MIN_SEVERITY_ALIASES.get(
            fail_on.strip().upper(), fail_on.strip().upper()
        )
        rank = _SEVERITY_RANKS.get(label)
        if rank is None or rank > _SEVERITY_RANKS["HIGH"]:
            error = (
                f"unknown fail_on: {fail_on!r}. "
                "Use LOW, MEDIUM (or MED), or HIGH."
            )
            if json_output:
                return json.dumps({"tool": "scan_secrets", "path": path,
                                   "error": error})
            return f"Error: {error}"
        fail_label = {"LOW": "LOW", "MEDIUM": "MED", "HIGH": "HIGH"}[label]
        fail_rank = rank
    effective_baseline = (
        baseline if baseline is not None else config_settings["baseline"]
    )
    config_report = (
        config_settings if config_settings["path"] is not None else None
    )

    if effective_baseline is not None:
        if not os.path.isfile(effective_baseline):
            if json_output:
                return json.dumps({"tool": "scan_secrets", "path": path,
                                   "error": f"baseline does not exist: {effective_baseline}"})
            return f"Error: baseline does not exist: {effective_baseline}"
        baseline_hashes = _load_baseline(effective_baseline)
    else:
        auto = os.path.join(scan_root, BASELINE_FILENAME)
        baseline_hashes = _load_baseline(auto) if os.path.isfile(auto) else set()

    # Time the collection phase itself (file walk + matching + history
    # streaming), so a slow CI scan can be profiled per run: the header
    # carries `Scan duration: 0.123s` and JSON/SARIF carry the same
    # number. Config/baseline loading above is not timed — it is not
    # part of the scan.
    scan_started = time.monotonic()
    data, scan_error = _collect_secret_findings(
        path, scan_root, max_findings, exclude_patterns, baseline_hashes,
        since, history, entropy_threshold, effective_max_file_bytes,
    )
    duration_seconds = round(time.monotonic() - scan_started, 3)
    if scan_error is not None:
        if json_output:
            return json.dumps({"tool": "scan_secrets", "path": path,
                               "error": scan_error})
        return f"Error: {scan_error}"
    findings = data["findings"]
    scanned = data["scanned"]
    skipped_large = data["skipped_large"]
    suppressed = data["suppressed"]
    sev_counts = data["sev_counts"]
    history_info = data["history_info"]

    # Repo-wide dedup: one committed key checked into many files is still
    # one secret. Compare raw values (never the masked previews) so a
    # value is counted once even when it shows up in several places.
    unique = len({f["secret"] for f in findings})

    sev_summary = ", ".join(f"{s}: {sev_counts[s]}" for s in ("HIGH", "MED", "LOW"))
    header = (
        f"Secret scan of {path}"
        + (" (git history)" if history else "")
        + f"\nFiles scanned: {scanned}"
        + f"\nScan duration: {duration_seconds:.3f}s"
        + (f"\nSkipped (over {_format_byte_limit(effective_max_file_bytes)}): {skipped_large}" if skipped_large else "")
        + f"\nFindings: {len(findings)} ({sev_summary})\n"
        f"Unique secrets: {unique}"
    )
    # Severity gate: FAIL when any finding sits at or above the gate,
    # PASS otherwise — so a pipeline can block on real secrets without
    # grepping the finding list. `sev_counts` uses the scan labels
    # HIGH/MED/LOW; the MEDIUM alias maps back to MED for the rank.
    verdict = None
    gated = 0
    if fail_rank is not None:
        gated = sum(
            n for sev, n in sev_counts.items()
            if _SEVERITY_RANKS[_MIN_SEVERITY_ALIASES.get(sev, sev)] >= fail_rank
        )
        verdict = "FAIL" if gated else "PASS"
        if verdict == "FAIL":
            header += (
                f"\nVerdict: FAIL — {gated} finding(s) "
                f"at or above {fail_label}"
            )
        else:
            header += f"\nVerdict: PASS — no findings at or above {fail_label}"
    if history_info is not None:
        history_line = (
            f"\nGit history: {history_info['commits_scanned']} commit(s) scanned"
        )
        if history_info["truncated"]:
            history_line += (
                f" (limited to the {MAX_HISTORY_COMMITS} most recent)"
            )
        header += history_line
    if since is not None:
        header += f"\nIncremental scan: only files changed since {since}"
    if config_report is not None:
        header += (
            f"\nConfig: {os.path.relpath(config_report['path'], scan_root)}"
        )
    if suppressed:
        header += (
            f"\nSuppressed: {suppressed} acknowledged finding(s) "
            f"via {BASELINE_FILENAME}"
        )
    if findings:
        per_file = _per_file_counts(findings)
        header += "\nPer-file findings:\n" + "\n".join(
            f"  {fp}: {n}" for fp, n in per_file.items()
        )
        header += "\nUnique secrets by file:\n" + "\n".join(
            f"  {rec['match']} [{rec['severity']} {rec['type']}]: "
            f"{', '.join(rec['files'])} "
            f"({rec['findings']} finding{'s' if rec['findings'] != 1 else ''})"
            for rec in _unique_secret_files(findings)
        )
    if not findings:
        if sarif_output:
            return json.dumps(_report_sarif(path, scan_root, scanned, findings,
                                            unique, sev_counts, suppressed,
                                            since, history_info,
                                            skipped_large=skipped_large,
                                            config=config_report,
                                            duration_seconds=duration_seconds,
                                            fail_on=fail_label,
                                            verdict=verdict), indent=2)
        if json_output:
            return json.dumps(_report_json(path, scanned, findings,
                                           unique, sev_counts, suppressed,
                                           since, history_info,
                                           skipped_large=skipped_large,
                                           config=config_report,
                                           duration_seconds=duration_seconds,
                                           fail_on=fail_label,
                                           verdict=verdict))
        return header + "\n\nNo hardcoded secrets detected. [OK]"
    if sarif_output:
        return json.dumps(_report_sarif(path, scan_root, scanned, findings,
                                        unique, sev_counts, suppressed,
                                        since, history_info,
                                        skipped_large=skipped_large,
                                        config=config_report,
                                        duration_seconds=duration_seconds,
                                        fail_on=fail_label,
                                        verdict=verdict), indent=2)
    if json_output:
        return json.dumps(_report_json(path, scanned, findings,
                                       unique, sev_counts, suppressed,
                                       since, history_info,
                                       skipped_large=skipped_large,
                                       config=config_report,
                                       duration_seconds=duration_seconds,
                                       fail_on=fail_label,
                                       verdict=verdict), indent=2)

    def _render_finding(f):
        lines = ", ".join(str(n) for n in f["lines"])
        loc = f"{f['file']}:{lines}"
        if "commit" in f:
            loc += f" (commit {f['commit']})"
        return (
            f"  [{f['severity']}] {f['type']}\n"
            f"      {loc}\n"
            f"      match: {_mask(f['secret'])}"
        )

    rendered = "\n\n".join(_render_finding(f) for f in findings)
    note = (
        "\n\nNote: these are heuristic matches and may include false positives. "
        "Rotate any real secret that is committed to source control."
    )
    if history:
        note += (
            " History findings stay in git until the history itself is "
            "rewritten — removing the file from HEAD is not enough."
        )
    return header + "\n\n" + rendered + note


@mcp.tool()
def generate_baseline(
    path: str,
    max_findings: int = 200,
    exclude: str | None = None,
    since: str | None = None,
    history: bool = False,
    config: str | None = None,
    entropy_threshold: float | None = None,
    max_file_bytes: int | None = None,
) -> str:
    """Generate the finding hashes for the current scan, ready to write
    to a `.guardx-baseline` file.

    Runs exactly the same collection phase as `scan_secrets` (same file
    selection, `.gitignore`/`exclude` handling, history mode, and
    entropy threshold from `.guardx.toml`), then returns one SHA-256
    hash per line — sorted, deduplicated, one hash per distinct
    (file, type, secret) finding — so a team can acknowledge a reviewed
    batch without hand-computing hashes:

        open(".guardx-baseline", "w").write(generate_baseline("."))

    No baseline is applied while generating: an existing baseline would
    hide the very findings the new baseline must capture, so
    acknowledged findings are included and a regenerated baseline stays
    complete. An empty string means the scan found nothing. The `config`
    file's `exclude` and `entropy_threshold` still apply; its `baseline`
    setting is ignored, for the same reason. An explicit
    `entropy_threshold=` argument (a number between 0, exclusive, and 8)
    wins over the config file, exactly as in `scan_secrets`, so a
    baseline generated for a raised bar matches the scan that uses it.
    `history` rejects `since=`, exactly as `scan_secrets` does.
    """
    if not os.path.exists(path):
        return f"Error: path does not exist: {path}"

    if history and since is not None:
        return (
            "Error: history and since cannot be combined: history scans "
            "the git log, since selects working-tree files"
        )

    # scan_root anchors relative paths for every mode: a single file's
    # own directory, otherwise the path.
    scan_root = (
        os.path.dirname(os.path.abspath(path))
        if os.path.isfile(path)
        else os.path.abspath(path)
    )

    config_settings, config_error = _load_scan_config(scan_root, config)
    if config_error is not None:
        return f"Error: {config_error}"
    exclude_patterns = (
        _parse_exclude(exclude) if exclude is not None
        else config_settings["exclude"]
    )
    entropy_threshold = (
        entropy_threshold
        if entropy_threshold is not None
        else config_settings["entropy_threshold"]
    )
    if (
        isinstance(entropy_threshold, bool)
        or not isinstance(entropy_threshold, (int, float))
        or not 0 < entropy_threshold <= 8
    ):
        return "Error: entropy_threshold must be a number between 0 and 8"
    entropy_threshold = float(entropy_threshold)

    effective_max_file_bytes = (
        max_file_bytes
        if max_file_bytes is not None
        else config_settings["max_file_bytes"]
    )
    if (
        isinstance(effective_max_file_bytes, bool)
        or not isinstance(effective_max_file_bytes, int)
        or effective_max_file_bytes <= 0
    ):
        return "Error: max_file_bytes must be a positive integer"

    data, scan_error = _collect_secret_findings(
        path, scan_root, max_findings, exclude_patterns, set(),
        since, history, entropy_threshold, effective_max_file_bytes,
    )
    if scan_error is not None:
        return f"Error: {scan_error}"

    hashes = sorted({
        _finding_hash(f["rel"], f["type"], f["secret"])
        for f in data["findings"]
    })
    return "\n".join(hashes) + ("\n" if hashes else "")


# ---------------------------------------------------------------------------
# Tool 2: dependency vulnerability audit via OSV.dev (keyless)
# ---------------------------------------------------------------------------

OSV_QUERY = "https://api.osv.dev/v1/query"
OSV_QUERYBATCH = "https://api.osv.dev/v1/querybatch"
MAX_DEPS = 100
OSV_MAX_ATTEMPTS = 4  # initial try + up to 3 retries on HTTP 429
OSV_MAX_RETRY_WAIT = 60.0  # never wait longer than this per retry


def _parse_requirements(text: str):
    """Yield (name, version) for pinned (==) requirements lines.

    Extras and environment markers are stripped — the pin is what OSV
    needs, and both forms are common in real-world files::

        requests[security]==2.28.0            -> ("requests", "2.28.0")
        package==1.0; python_version > "3.8"  -> ("package", "1.0")

    Anything without an exact `==` pin (ranges, bare names, `-r` includes
    and other options) is skipped, as before.
    """
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        # Environment markers follow a ';' — everything after it is a
        # condition on the install, not part of the pin.
        line = line.split(";", 1)[0].strip()
        m = re.match(
            r"^([A-Za-z0-9._-]+)(?:\s*\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+!-]+)",
            line,
        )
        if m:
            yield m.group(1), m.group(2)


def _parse_package_json(text: str):
    """Yield (name, version) for npm deps, stripping range prefixes."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    for section in ("dependencies", "devDependencies"):
        for name, ver in (data.get(section) or {}).items():
            cleaned = re.sub(r"^[\^~>=<\s]+", "", str(ver)).strip()
            if re.match(r"^\d+\.\d+", cleaned):
                yield name, cleaned


def _retry_after_seconds(value: str | None) -> float | None:
    """Parse a `Retry-After` header value into seconds (delta-seconds form
    only); return None when absent, non-numeric, or negative. The HTTP-date
    form is deliberately not parsed — a date is useless without trusting the
    server clock."""
    if value is None:
        return None
    try:
        seconds = int(str(value).strip())
    except ValueError:
        return None
    return float(seconds) if seconds >= 0 else None


def _parse_go_mod(text: str):
    """Yield (module, version) for `require` entries in a go.mod file.

    Handles both the block form::

        require (
            example.com/mod v1.2.3
            example.com/other v0.4.0 // indirect
        )

    and the single-line form (`require example.com/mod v1.2.3`).
    Versions keep their leading `v` — OSV's Go ecosystem normalises it.
    Only pinned module versions are reported; other directives
    (`module`, `go`, `replace`, `retract`, `exclude`, ...) are ignored.
    """
    in_block = False
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        if in_block:
            if line == ")":
                in_block = False
                continue
            parts = line.split()
            if len(parts) >= 2 and parts[0][0].isalnum():
                yield parts[0], parts[1]
            continue
        if line.startswith("require"):
            rest = line[len("require"):].strip()
            if rest.startswith("("):
                in_block = True
                continue
            parts = rest.split()
            if len(parts) >= 2 and parts[0][0].isalnum():
                yield parts[0], parts[1]


def _parse_pom_xml(text: str):
    """Yield (group:artifact, version) for `<dependency>` entries in a
    Maven `pom.xml`.

    OSV's Maven ecosystem names a package `groupId:artifactId`, so that
    is the name yielded here. Only the project's own `<dependencies>`
    block is read — `<dependencyManagement>` entries are version-only
    declarations, not dependencies, and are skipped. A version written
    as a property reference (`${spring.version}`) is resolved from the
    POM's `<properties>` block when possible; references that cannot be
    resolved (including inherited parent versions, which live outside
    this file) are skipped rather than queried with a placeholder.
    Dependencies without a version are skipped the same way. Malformed
    XML yields nothing, so a broken POM never breaks the audit.
    Namespace-agnostic: Maven POMs declare the
    `http://maven.apache.org/POM/4.0.0` namespace, and namespace-free
    POMs must parse the same way.
    """
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return

    def local(tag: str) -> str:
        return tag.rsplit("}", 1)[-1]

    def children(elem, name: str):
        return [c for c in elem if local(c.tag) == name]

    def text_of(elem, name: str):
        found = children(elem, name)
        if not found or found[0].text is None:
            return None
        return found[0].text.strip()

    properties = {}
    for props in children(root, "properties"):
        for prop in props:
            if prop.text is not None:
                properties[local(prop.tag)] = prop.text.strip()

    def resolve(value: str) -> str | None:
        def repl(match):
            name = match.group(1)
            return properties.get(name, match.group(0))

        resolved = re.sub(r"\$\{([^}]+)\}", repl, value)
        return None if "${" in resolved else resolved

    for deps_block in children(root, "dependencies"):
        for dep in children(deps_block, "dependency"):
            group = text_of(dep, "groupId")
            artifact = text_of(dep, "artifactId")
            version = text_of(dep, "version")
            if not group or not artifact or not version:
                continue
            version = resolve(version)
            if version is None:
                continue
            yield f"{group}:{artifact}", version


# Dependency configurations recognised in Gradle build scripts, in both
# the Groovy DSL (`implementation "g:a:v"`) and the Kotlin DSL
# (`implementation("g:a:v")`). `platform` / `enforcedPlatform` are
# deliberately absent: a BOM pins other versions rather than being a
# dependency itself.
_GRADLE_CONFIGURATIONS = frozenset({
    "implementation", "api", "compileOnly", "runtimeOnly",
    "testImplementation", "testRuntimeOnly", "testCompileOnly",
    "testFixturesImplementation", "testFixturesApi",
    "annotationProcessor", "testAnnotationProcessor",
    "kapt", "testKapt", "ksp", "testKsp",
    "compile", "runtime", "provided", "developmentOnly",
    "classpath", "testClasspath",
})

_GRADLE_GAV_RE = re.compile(
    r"""^(?P<config>[A-Za-z_][A-Za-z0-9_]*)\s*\(?\s*["'](?P<gav>[^"']+)["']"""
)

_GRADLE_MAP_RE = re.compile(
    r"""^(?P<config>[A-Za-z_][A-Za-z0-9_]*)\s*\(?\s*"""
    r"""group\s*[:=]\s*["'](?P<group>[^"']+)["']\s*,\s*"""
    r"""name\s*[:=]\s*["'](?P<name>[^"']+)["']\s*,\s*"""
    r"""version\s*[:=]\s*["'](?P<version>[^"']+)["']"""
)


def _parse_gradle(text: str):
    """Yield (group:artifact, version) for dependency declarations in a
    Gradle build script (`build.gradle` / `build.gradle.kts`).

    OSV's Maven ecosystem names a package `groupId:artifactId`, so that
    is the name yielded here — Gradle's Java dependencies are Maven
    coordinates. Both DSLs are read:

    - quoted GAV strings, Groovy and Kotlin forms::

        implementation "org.apache.commons:commons-lang3:3.12.0"
        implementation("org.apache.commons:commons-lang3:3.12.0")
        api 'com.google.code.gson:gson:2.10.1'

    - single-line map notation, Groovy (`group: ...`) and Kotlin
      (`group = ...`) forms::

        implementation group: 'org.foo', name: 'bar', version: '1.0.0'

    Only exact versions are reported. Skipped rather than guessed at:
    version-catalog references (`implementation(libs.spring.core)`),
    `project(...)` / `files(...)` / `platform(...)` entries, dynamic
    versions (`1.+`, `latest.release`), and interpolated versions
    (`${libVersion}`) — OSV needs a concrete version to query.
    Multi-line map notation is not parsed; a declaration split across
    lines is skipped the same way.
    """
    for raw in text.splitlines():
        line = raw.split("//", 1)[0].strip()
        if not line:
            continue
        m = _GRADLE_MAP_RE.match(line)
        if m and m.group("config") in _GRADLE_CONFIGURATIONS:
            group, name, version = (
                m.group("group"), m.group("name"), m.group("version"))
            if "$" not in version and _is_gradle_version(version):
                yield f"{group}:{name}", version
            continue
        m = _GRADLE_GAV_RE.match(line)
        if m and m.group("config") in _GRADLE_CONFIGURATIONS:
            parts = m.group("gav").split(":")
            if len(parts) != 3:
                continue
            group, name, version = parts
            if not group or not name:
                continue
            if "$" in m.group("gav"):
                continue
            if _is_gradle_version(version):
                yield f"{group}:{name}", version


def _is_gradle_version(version: str) -> bool:
    """True when a Gradle version string is a concrete pinned version:
    it starts with a digit and carries no dynamic-version marker
    (`+`, `latest.*`) or interpolation. `1.0.0-SNAPSHOT` and
    `2.0.0+build` metadata are fine — only a trailing `+` used as a
    Gradle dynamic-version wildcard (`1.+`) is rejected."""
    if not version or not version[0].isdigit():
        return False
    if version.endswith("+"):
        return False
    return True


# Package-URL type -> OSV ecosystem, for CycloneDX SBOM components.
_PURL_ECOSYSTEMS = {
    "maven": "Maven",
    "npm": "npm",
    "pypi": "PyPI",
    "golang": "Go",
    "cargo": "crates.io",
}

# Filenames that mark a JSON file as a CycloneDX SBOM even when it
# omits the `bomFormat` field.
_SBOM_FILENAMES = ("sbom.json", "cyclonedx.json", "bom.json")

# Filenames that mark a JSON file as an SPDX SBOM even when it omits
# the `spdxVersion` field.
_SPDX_FILENAMES = ("spdx.json",)


def _parse_purl(purl: str):
    """(name, version, ecosystem) for a package URL, or None when the
    purl is malformed, has no version, or names an ecosystem GuardX
    does not query.

    `pkg:maven/org.apache.commons/commons-lang3@3.12.0` becomes
    `org.apache.commons:commons-lang3` (the OSV Maven package name),
    `pkg:npm/%40angular/core@16.0.0` becomes `@angular/core` (scoped
    npm names are URL-decoded), and
    `pkg:golang/github.com/gin-gonic/gin@v1.9.1` keeps its `v` prefix —
    OSV's Go ecosystem normalises it. Qualifiers (`?...`) and subpaths
    (`#...`) never affect a package's identity and are stripped.
    """
    if not isinstance(purl, str) or not purl.startswith("pkg:"):
        return None
    rest = re.split(r"[?#]", purl[4:], maxsplit=1)[0]
    ptype, slash, path = rest.partition("/")
    if not slash:
        return None
    ecosystem = _PURL_ECOSYSTEMS.get(ptype.lower())
    if ecosystem is None:
        return None
    if "@" not in path:
        return None
    path, _, version = path.rpartition("@")
    version = unquote(version)
    if not version:
        return None
    segments = [unquote(s) for s in path.split("/") if s]
    if not segments:
        return None
    name = segments[-1]
    namespace = "/".join(segments[:-1])
    if not name:
        return None
    ptype = ptype.lower()
    if ptype == "maven":
        name = f"{namespace}:{name}" if namespace else name
    elif ptype in ("golang", "npm"):
        name = f"{namespace}/{name}" if namespace else name
    return name, version, ecosystem


def _is_cyclonedx(data, name_lower: str) -> bool:
    """True when parsed JSON is a CycloneDX SBOM: a `bomFormat`
    of "CycloneDX" says so outright, and a file named like an SBOM
    (`sbom.json`, `cyclonedx.json`, `bom.json`, `*.cdx.json`) with a
    `components` list counts too, for exporters that omit the field.
    Anything else — a package.json with an incidental `components`
    key, for example — is not an SBOM."""
    if not isinstance(data, dict):
        return False
    if str(data.get("bomFormat", "")).lower() == "cyclonedx":
        return True
    if name_lower in _SBOM_FILENAMES or name_lower.endswith(".cdx.json"):
        return isinstance(data.get("components"), list)
    return False


def _parse_cyclonedx_sbom(data):
    """Yield (name, version, ecosystem) for the components of a parsed
    CycloneDX SBOM.

    Each component is identified by its package URL (`purl`), which
    carries both the ecosystem and the canonical package name — so one
    SBOM can mix Maven, npm, PyPI, Go, and crates.io components and
    each is queried against its own ecosystem. Components without a
    purl (or with an unsupported purl type, or no version) are skipped
    rather than guessed at: without a purl there is no reliable way to
    tell which ecosystem a bare name belongs to. The SBOM's own root
    component (`metadata.component`) is the audited project itself,
    not a dependency, and is not yielded."""
    components = data.get("components") if isinstance(data, dict) else None
    if not isinstance(components, list):
        return
    for comp in components:
        if not isinstance(comp, dict):
            continue
        parsed = _parse_purl(comp.get("purl"))
        if parsed is not None:
            yield parsed


def _is_spdx(data, name_lower: str) -> bool:
    """True when parsed JSON is an SPDX SBOM: an `spdxVersion` of
    "SPDX-2.x" says so outright, and a file named like an SBOM
    (`spdx.json`, `*.spdx.json`) with a `packages` list counts too,
    for exporters that omit the field. Anything else — a random JSON
    file with an incidental `packages` key, for example — is not an
    SBOM."""
    if not isinstance(data, dict):
        return False
    if str(data.get("spdxVersion", "")).upper().startswith("SPDX-2."):
        return True
    if name_lower in _SPDX_FILENAMES or name_lower.endswith(".spdx.json"):
        return isinstance(data.get("packages"), list)
    return False


def _parse_spdx_sbom(data):
    """Yield (name, version, ecosystem) for the packages of a parsed
    SPDX SBOM.

    Each package is identified by the `purl` entry in its
    `externalRefs`, which carries both the ecosystem and the canonical
    package name — so one SBOM can mix Maven, npm, PyPI, Go, and
    crates.io packages and each is queried against its own ecosystem.
    Packages without a purl (or with an unsupported purl type, or no
    version) are skipped rather than guessed at: without a purl there
    is no reliable way to tell which ecosystem a bare name belongs to.
    The packages the document itself describes (`documentDescribes`)
    are the audited project, not a dependency, and are not yielded —
    the SPDX mirror of CycloneDX's `metadata.component` skip."""
    if not isinstance(data, dict):
        return
    described = data.get("documentDescribes")
    described_ids = set(described) if isinstance(described, list) else set()
    packages = data.get("packages")
    if not isinstance(packages, list):
        return
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        if pkg.get("SPDXID") in described_ids:
            continue
        refs = pkg.get("externalRefs")
        if not isinstance(refs, list):
            continue
        for ref in refs:
            if not isinstance(ref, dict):
                continue
            if str(ref.get("referenceType", "")).lower() != "purl":
                continue
            parsed = _parse_purl(ref.get("referenceLocator"))
            if parsed is not None:
                yield parsed
                break


def _parse_package_lock(text: str):
    """Yield (name, version) pairs from a `package-lock.json`.

    Handles the v2/v3 `packages` map (keys are `node_modules/...`
    paths; scoped names keep their `@scope/` prefix, nested copies
    resolve to the last `node_modules` segment) and the legacy v1
    `dependencies` tree (recursed, since nested deps carry their own
    versions). Exact (name, version) duplicates — v2 files carry both
    maps — are yielded once.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    seen = set()

    def emit(name, version):
        if name and version:
            pair = (str(name), str(version))
            if pair not in seen:
                seen.add(pair)
                yield pair

    for key, info in (data.get("packages") or {}).items():
        if not key or not isinstance(info, dict):
            continue
        version = info.get("version")
        if not version:
            continue
        parts = str(key).split("/")
        idxs = [i for i, p in enumerate(parts) if p == "node_modules"]
        name_parts = parts[idxs[-1] + 1:] if idxs else parts
        if name_parts:
            yield from emit("/".join(name_parts), version)

    def walk_deps(deps):
        if not isinstance(deps, dict):
            return
        for name, info in deps.items():
            if not isinstance(info, dict):
                continue
            yield from emit(name, info.get("version"))
            yield from walk_deps(info.get("dependencies"))

    yield from walk_deps(data.get("dependencies"))


def _parse_yarn_lock(text: str):
    """Yield (name, version) pairs from a ``yarn.lock`` (v1 classic or Berry v2+).

    **v1 (classic yarn)**
    Entry headers are one or more comma-separated descriptors ending with
    ``:``, not indented. Each descriptor is a quoted or unquoted
    ``name@range`` string. The resolved version follows on the next
    indented line as ``  version "x.y.z"``. Scoped names (``@scope/name``)
    contain a leading ``@``; splitting on the **last** ``@`` separates the
    name from the range in both scoped and simple cases.

    **Berry v2/3/4 (v6 / v8 metadata)**
    Descriptors carry an explicit protocol: ``name@npm:range``. Only
    ``npm:`` entries are audited; ``workspace:``, ``patch:``, ``file:``,
    ``link:``, and any other protocol entries are skipped entirely. The
    version line is unquoted: ``  version: x.y.z``.

    Rules applied to both formats:
    - Parse line by line; never raise on malformed or empty input.
    - Each descriptor in one entry maps to the same resolved version: one
      ``(name, version)`` pair is yielded per descriptor (after protocol
      filtering).
    - Exact ``(name, version)`` duplicates across entries are yielded once
      (first-seen order).
    - The ``__metadata:`` block (Berry) has no version line and is skipped.
    - Versions are kept as written (bare semver; no leading ``v`` stripping).
    """
    if not text or not text.strip():
        return

    seen: set[tuple[str, str]] = set()
    # Descriptors of the entry currently being read, as (name, skip)
    # pairs; skip=True means the descriptor was filtered out (a non-npm
    # protocol, `__metadata`, or unparseable) and must not emit a pair
    # even when the entry's version line is found.
    current_descriptors: list[tuple[str, bool]] = []
    has_version = False

    def _parse_descriptor(raw: str) -> tuple[str, bool]:
        """(name, skip) from one descriptor string (quotes already stripped).

        Scoped names (``@scope/name@range``) split on the *last* ``@``;
        plain names split on the *first* ``@`` — a patch descriptor such as
        ``pkg@patch:orig@^1.0.0#./p.patch`` must split at the first ``@``,
        or the ``patch:`` protocol would hide inside the name. A Berry
        alias (``alias@npm:real@range`` / ``@scope/alias@npm:@scope/real@range``)
        resolves to the real package name; a plain ``npm:`` protocol
        descriptor (``pkg@npm:^1.0.0``) keeps its own name.
        """
        raw = raw.strip()
        if not raw or raw == "__metadata":
            return ("", True)
        # Non-registry protocols anywhere in the descriptor: skip the
        # whole entry. Checked first, because a scoped patch descriptor
        # (``@scope/pkg@patch:@scope/orig@1.0.0#...``) would otherwise
        # split on the wrong '@' and look like a real package.
        if any(m in raw for m in ("@patch:", "@workspace:", "@file:",
                                  "@link:", "@portal:", "@exec:",
                                  "@git+", "@https:", "@http:")):
            return ("", True)
        # Berry alias: "@npm:" followed by a real name@range resolves to
        # the real package. A bare "npm:" range ("pkg@npm:^1.0.0") has no
        # '@' after the marker and falls through to normal parsing.
        npm_idx = raw.find("@npm:")
        if npm_idx != -1:
            target = raw[npm_idx + len("@npm:"):]
            if "@" in target:
                if target.startswith("@"):
                    at = target.rfind("@")
                else:
                    at = target.find("@")
                if at > 0:
                    return (target[:at], False)
        if raw.startswith("@"):
            at = raw.rfind("@")
            if at <= 0:
                return ("", True)
        else:
            at = raw.find("@")
            if at <= 0:
                return ("", True)
        name = raw[:at]
        rest = raw[at + 1:]
        if not name:
            return ("", True)
        for proto in ("npm:", "workspace:", "patch:", "file:", "link:",
                      "portal:", "exec:"):
            if rest.startswith(proto):
                return (name, proto != "npm:")
        if rest.startswith(("git+", "https:", "http:")):
            return (name, True)
        return (name, False)

    def _split_header(header: str):
        """Split a v1 entry header on commas outside double quotes.

        A range may itself contain a comma (``"pkg@>=1.0.0, <2.0.0"``);
        a naive split would cut that descriptor in two.
        """
        parts = []
        current = []
        in_quotes = False
        for ch in header:
            if ch == '"':
                in_quotes = not in_quotes
                current.append(ch)
            elif ch == "," and not in_quotes:
                parts.append("".join(current))
                current = []
            else:
                current.append(ch)
        parts.append("".join(current))
        return parts

    for raw_line in text.splitlines():
        line = raw_line

        # Version line (indented) — checked first so it is never mistaken
        # for a header: v1 `  version "x.y.z"`, Berry `  version: x.y.z`.
        if line.startswith("  "):
            stripped = line.strip()
            version: str | None = None
            m = re.match(r'^version\s+"([^"]+)"$', stripped)
            if m:
                version = m.group(1)
            if version is None:
                m = re.match(r'^version:\s+"?([^\s"]+)"?$', stripped)
                if m:
                    version = m.group(1)
            if version is not None and not has_version:
                has_version = True
                for name, skip in current_descriptors:
                    if skip or not name:
                        continue
                    pair = (name, version)
                    if pair not in seen:
                        seen.add(pair)
                        yield pair
            continue

        # Entry header (not indented, ends with ':'): one or more
        # comma-separated descriptors. A new header discards the previous
        # entry, which had no version line and is skipped.
        if line.endswith(":") and not line.startswith(" ") and not line.startswith("#"):
            current_descriptors = []
            has_version = False
            header = line[:-1]  # strip trailing ':'
            for rd in _split_header(header):
                rd = rd.strip().strip('"')
                if not rd:
                    continue
                current_descriptors.append(_parse_descriptor(rd))
        # Blank lines, comments and anything else are ignored.


def _parse_pnpm_lock(text: str):
    """Yield ``(name, version)`` pairs from a ``pnpm-lock.yaml`` (v6 or v9).

    Parses line-by-line without a YAML library (stdlib-only, Python 3.10-safe).
    Never raises on malformed or empty input.

    **Sections recognised**

    ``packages:``
        Each package entry is a column-2 key of the form
        ``/name@version:`` or ``/@scope/name@version:``.  The leading
        ``/`` and trailing ``:`` are stripped; a trailing ``(...)`` peer
        suffix (e.g. ``(react@18.2.0)``) is stripped before splitting
        name from version on the *last* ``@`` (scoped names begin with
        ``@``, so the first ``@`` is part of the name).  Aliased entries
        of the form ``/alias@npm:real@1.0.0`` — where the key contains
        ``@npm:`` — resolve to the *real* package (the ``name@version``
        after the ``npm:`` prefix) instead of the alias.  Keys whose
        resolved version starts with ``file:``, ``link:``, ``git+``,
        ``http:``, or ``https:`` are skipped.

    ``importers:``
        Each importer block lists ``dependencies:``, ``devDependencies:``,
        and ``optionalDependencies:`` groups.  Under each group, package
        names appear at indent 6 (ending with ``:``) and their resolved
        ``version:`` field appears at indent 8.  The ``specifier:`` field
        (the range written in package.json) is never treated as a version.
        Non-registry versions (``file:``, ``link:``, ``git+``, ``http``)
        are skipped.  Importers entries cover direct dependencies; in a
        complete lockfile they are already present in ``packages:``, but
        they are read too so a lockfile without a ``packages:`` section
        still yields its direct dependencies.

    ``snapshots:``
        Present in v9; repeats the same keys as ``packages:`` and is
        ignored entirely to avoid double-counting.

    **Deduplication**
        Exact ``(name, version)`` duplicates across sections are yielded
        once, in first-seen order.
    """
    if not text or not text.strip():
        return

    seen: set[tuple[str, str]] = set()

    # Sections: "packages", "importers", "snapshots", or None (other/top-level)
    section: str | None = None

    # Importer-section state
    _DEP_GROUPS = {"dependencies:", "devdependencies:", "optionaldependencies:"}
    in_dep_group = False          # currently inside a dep-group block
    importer_pkg_name: str | None = None  # package name at indent-6

    def _emit(name: str, version: str):
        pair = (name, version)
        if pair not in seen:
            seen.add(pair)
            return pair
        return None

    def _split_packages_key(key: str):
        """(name, version) from a packages-section key, or None to skip."""
        # Strip leading '/' and trailing peer suffix '(...)'
        key = key.lstrip("/")
        paren = key.find("(")
        if paren != -1:
            key = key[:paren]
        key = key.strip()
        if not key:
            return None

        # Non-registry targets (file:/link:/git+/http(s):) are skipped
        # before any splitting: a git URL can itself contain '@'
        # (e.g. git+ssh://git@github.com/...), which would defeat the
        # last-'@' split below.
        if any(m in key for m in ("@file:", "@link:", "@git+", "@http:", "@https:")):
            return None

        # Aliased key: contains '@npm:' — resolve to the real package.
        # e.g. "alias@npm:real@1.0.0"  ->  name="real", version="1.0.0"
        npm_marker = "@npm:"
        npm_idx = key.find(npm_marker)
        if npm_idx != -1:
            key = key[npm_idx + len(npm_marker):]

        # Split on last '@' to separate name from version.
        at = key.rfind("@")
        if at <= 0:
            return None
        name = key[:at]
        version = key[at + 1:]
        if not name or not version:
            return None
        # Skip non-registry versions
        if version.startswith(("file:", "link:", "git+", "http:", "https:")):
            return None
        return name, version

    for raw_line in text.splitlines():
        # Ignore tab-indented lines (malformed)
        if raw_line.startswith("\t"):
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if not stripped or stripped.startswith("#"):
            continue

        # Column-0 lines ending with ':' set the current section.
        if indent == 0 and stripped.endswith(":") and " " not in stripped:
            section_name = stripped[:-1].lower()
            if section_name in ("packages", "importers", "snapshots"):
                section = section_name
            else:
                section = None
            in_dep_group = False
            importer_pkg_name = None
            continue

        # --- packages section ---
        if section == "packages":
            if indent == 2 and stripped.endswith(":"):
                # Keys are '/name@version:' but may be quoted or slash-less
                # in hand-written or newer lockfiles; strip matching quotes.
                key = stripped[:-1].strip().strip("\"'")
                result = _split_packages_key(key)
                if result is not None:
                    pair = _emit(result[0], result[1])
                    if pair is not None:
                        yield pair
            continue

        # --- snapshots section: ignored ---
        if section == "snapshots":
            continue

        # --- importers section ---
        if section == "importers":
            # Indent-2: importer paths (e.g. ".:", "packages/foo:") — reset state
            if indent == 2:
                in_dep_group = False
                importer_pkg_name = None
                continue
            # Indent-4: dependency group headers
            if indent == 4:
                importer_pkg_name = None
                in_dep_group = stripped.lower() in _DEP_GROUPS
                continue
            if not in_dep_group:
                continue
            # Indent-6: package name line ending with ':'
            if indent == 6 and stripped.endswith(":") and ":" not in stripped[:-1]:
                importer_pkg_name = stripped[:-1]
                continue
            # Indent-8: field lines under the current package name
            if indent == 8 and importer_pkg_name is not None:
                # Ignore specifier lines
                if stripped.startswith("specifier:"):
                    continue
                if stripped.startswith("version:"):
                    raw_ver = stripped[len("version:"):].strip().strip("'\"")
                    # Strip peer suffix
                    paren = raw_ver.find("(")
                    if paren != -1:
                        raw_ver = raw_ver[:paren].rstrip()
                    if not raw_ver:
                        continue
                    if raw_ver.startswith(("file:", "link:", "git+", "http:", "https:")):
                        continue
                    # Aliased dep: version is "real-pkg@1.2.3" — resolve
                    # to the real package name and version.
                    pkg_name = importer_pkg_name
                    if "@" in raw_ver:
                        if raw_ver.startswith("@"):
                            at = raw_ver.rfind("@")
                        else:
                            at = raw_ver.find("@")
                        if at > 0:
                            pkg_name, raw_ver = raw_ver[:at], raw_ver[at + 1:]
                    pair = _emit(pkg_name, raw_ver)
                    if pair is not None:
                        yield pair
                continue
            # Any other indent inside importers clears pkg name if shallower than 8
            if indent < 8:
                importer_pkg_name = None


def _parse_toml_lock(text: str):
    """Yield (name, version) pairs from `poetry.lock` / `Cargo.lock`.

    Both formats are TOML with one `[[package]]` block per dependency;
    each block's `name`/`version` lines are read and everything else
    (sources, checksums, dependency lists, `[package.dependencies]`
    sub-tables) is ignored. No TOML library is needed — and none is
    assumed, since the stdlib only gained `tomllib` in Python 3.11
    while GuardX supports 3.10.
    """
    current = {}
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[["):
            if isinstance(current, dict) and current.get("name") and current.get("version"):
                yield current["name"], current["version"]
            current = {} if line == "[[package]]" else None
            continue
        if not isinstance(current, dict):
            continue
        m = re.match(r'^name\s*=\s*"([^"]+)"', line)
        if m:
            current["name"] = m.group(1)
            continue
        m = re.match(r'^version\s*=\s*"([^"]+)"', line)
        if m:
            current["version"] = m.group(1)
    if isinstance(current, dict) and current.get("name") and current.get("version"):
        yield current["name"], current["version"]


def _parse_pipfile_lock(text: str):
    """Yield (name, version) pairs from a `Pipfile.lock`.

    Pipenv's lockfile is JSON: the `default` and `develop` sections
    map package names to entries whose `version` field is a `==` pin
    (`"==2.28.0"`). Entries without a pin — `"*"` versions, editable
    installs, git/path references — are skipped rather than queried
    with a placeholder, and exact (name, version) duplicates (a
    package pinned identically in both sections) are yielded once.
    Malformed JSON yields nothing, so a broken lockfile never breaks
    the audit.
    """
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return
    if not isinstance(data, dict):
        return
    seen = set()
    for section in ("default", "develop"):
        entries = data.get(section)
        if not isinstance(entries, dict):
            continue
        for name, info in entries.items():
            if not isinstance(info, dict):
                continue
            version = info.get("version")
            if not isinstance(version, str):
                continue
            version = version.strip()
            if not version.startswith("=="):
                continue
            version = version[2:].strip()
            if not version or version == "*":
                continue
            pair = (str(name), version)
            if pair not in seen:
                seen.add(pair)
                yield pair


def _parse_pipfile(text: str):
    """Yield (name, version) pairs from a `Pipfile`'s pinned entries.

    Only the `[packages]` and `[dev-packages]` sections are read, and
    only entries with an exact `==` pin — plain strings
    (`requests = "==2.28.0"`) or inline tables
    (`flask = {version = "==2.2.2", extras = [...]}`). Unpinned
    entries (`"*"`, `{git = ...}` / `{path = ...}` / `{editable =
    true}`), other sections (`[source]`, `[requires]`, `[scripts]`),
    and comments are skipped. No TOML library is needed — and none is
    assumed, since the stdlib only gained `tomllib` in Python 3.11
    while GuardX supports 3.10.
    """
    in_packages = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            m = re.match(r"^\[\s*([A-Za-z0-9_.-]+)\s*\]", line)
            in_packages = bool(m) and m.group(1) in (
                "packages",
                "dev-packages",
            )
            continue
        if not in_packages:
            continue
        m = re.match(
            r"^([A-Za-z0-9._-]+)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'"
            r"|\{[^}]*\bversion\s*=\s*[\"']([^\"']+)[\"'][^}]*\})",
            line,
        )
        if not m:
            continue
        version = m.group(2) or m.group(3) or m.group(4)
        if version is None:
            continue
        version = version.strip()
        if not version.startswith("=="):
            continue
        version = version[2:].strip()
        if version and version != "*":
            yield m.group(1), version


async def _osv_query(client: httpx.AsyncClient, name: str, version: str, ecosystem: str):
    payload = {"version": version, "package": {"name": name, "ecosystem": ecosystem}}
    attempt = 0
    while True:
        try:
            resp = await client.post(OSV_QUERY, json=payload)
        except httpx.RequestError:
            return name, version, None
        if resp.status_code != 200:
            attempt += 1
            if resp.status_code != 429 or attempt >= OSV_MAX_ATTEMPTS:
                return name, version, None
            # Honor Retry-After when present, else exponential backoff
            # (1s, 2s, 4s), clamped so one bad header can't stall the scan.
            retry_after = _retry_after_seconds(resp.headers.get("retry-after"))
            wait = retry_after if retry_after is not None else 2.0 ** (attempt - 1)
            await asyncio.sleep(min(wait, OSV_MAX_RETRY_WAIT))
            continue
        vulns = resp.json().get("vulns", [])
        return name, version, vulns


async def _osv_querybatch(client: httpx.AsyncClient, deps: list, ecosystem: str):
    """[(name, version, vulns | None)] for every dep in `deps`, from a
    single `POST /v1/querybatch` call.

    The response's `results` array is in query order, so result `i`
    belongs to dep `i`; an entry without a `vulns` key means no known
    vulnerabilities. Retry behaviour mirrors `_osv_query`: HTTP 429 is
    retried up to OSV_MAX_ATTEMPTS times honouring `Retry-After` (else
    exponential 1s/2s/4s, clamped), other non-200 statuses and network
    failures fail the whole batch (every dep reported as a lookup
    failure, counted in the header) rather than silently claiming the
    batch clean. A response shorter than the query list is treated the
    same way for the missing tail — a truncated batch must not read as
    "no vulnerabilities". `_osv_query` stays for single-package callers
    and its backoff tests; `audit_dependencies` uses this batch call."""
    queries = [
        {"version": version, "package": {"name": name, "ecosystem": ecosystem}}
        for name, version in deps
    ]
    attempt = 0
    while True:
        try:
            resp = await client.post(OSV_QUERYBATCH, json={"queries": queries})
        except httpx.RequestError:
            return [(name, version, None) for name, version in deps]
        if resp.status_code != 200:
            attempt += 1
            if resp.status_code != 429 or attempt >= OSV_MAX_ATTEMPTS:
                return [(name, version, None) for name, version in deps]
            retry_after = _retry_after_seconds(resp.headers.get("retry-after"))
            wait = retry_after if retry_after is not None else 2.0 ** (attempt - 1)
            await asyncio.sleep(min(wait, OSV_MAX_RETRY_WAIT))
            continue
        results = resp.json().get("results", [])
        out = []
        for i, (name, version) in enumerate(deps):
            if i >= len(results) or not isinstance(results[i], dict):
                out.append((name, version, None))
            else:
                out.append((name, version, results[i].get("vulns", [])))
        return out


# CVSS severity bands (OSV `severity` entries carry a numeric score).
_SEVERITY_RANKS = {"UNKNOWN": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
_MIN_SEVERITY_ALIASES = {"MED": "MEDIUM"}


def _vuln_cvss_score(vuln: dict) -> float | None:
    """Best (highest) numeric CVSS score on an OSV vuln, or None when the
    vuln carries no parseable score."""
    best = None
    for entry in vuln.get("severity", []) or []:
        try:
            score = float(entry.get("score"))
        except (TypeError, ValueError):
            continue
        if best is None or score > best:
            best = score
    return best


def _vuln_severity(vuln: dict) -> tuple[str, float | None]:
    """(label, score) for an OSV vuln, using standard CVSS bands:
    >= 9.0 CRITICAL, >= 7.0 HIGH, >= 4.0 MEDIUM, > 0 LOW, else UNKNOWN."""
    score = _vuln_cvss_score(vuln)
    if score is None:
        return "UNKNOWN", None
    if score >= 9.0:
        return "CRITICAL", score
    if score >= 7.0:
        return "HIGH", score
    if score >= 4.0:
        return "MEDIUM", score
    if score > 0:
        return "LOW", score
    return "UNKNOWN", score


def _worst_severity_per_package(
    findings: list[dict],
) -> list[tuple[str, str, str, float | None]]:
    """Return one ``(name, version, label, score)`` tuple per distinct
    package in *findings*, where ``label``/``score`` represent the
    package's worst kept vulnerability.

    "Worst" is determined first by ``_SEVERITY_RANKS[label]`` (highest
    rank wins), then by score descending within the same rank. A package
    whose vulnerabilities are all unscored is ``UNKNOWN`` with
    ``score=None``. The returned list is sorted worst-first (highest
    rank first); packages at the same rank are ordered alphabetically by
    name, then by version.
    """
    best: dict = {}
    for f in findings:
        key = (f["name"], f["version"])
        label, score = f["label"], f["score"]
        rank = _SEVERITY_RANKS[label]
        if key not in best:
            best[key] = (label, score)
        else:
            cur_label, cur_score = best[key]
            cur_rank = _SEVERITY_RANKS[cur_label]
            if rank > cur_rank:
                best[key] = (label, score)
            elif rank == cur_rank:
                # Both scored: take the higher score.
                if score is not None and (
                    cur_score is None or score > cur_score
                ):
                    best[key] = (label, score)
    result = [
        (name, version, label, score)
        for (name, version), (label, score) in best.items()
    ]
    result.sort(
        key=lambda t: (-_SEVERITY_RANKS[t[2]], t[0], t[1])
    )
    return result


def _version_tokens(version: str) -> list:
    """Sortable tokens for a version string: numeric runs become (0, int)
    and text runs (1, str), so 1.10.0 sorts after 1.9.0. A leading "v"
    is stripped; separators (`.`, `-`, `+`, `_`) just split the runs."""
    tokens = []
    for part in re.split(r"[.\-+_]", str(version).strip().lstrip("vV")):
        if not part:
            continue
        for tok in re.findall(r"\d+|[^\d]+", part):
            tokens.append((0, int(tok)) if tok.isdigit() else (1, tok))
    return tokens


def _version_cmp(a: str, b: str) -> int:
    """-1/0/1 version comparison, best-effort for the version strings OSV
    carries: numeric runs compare numerically, a trailing pre-release
    tag sorts below the bare release ("1.2.3rc1" < "1.2.3"), and a
    shorter prefix sorts below its extension ("1.2" < "1.2.3"). Only
    used to decide whether a queried version sits below an OSV `fixed`
    version — never for security decisions."""
    ta, tb = _version_tokens(a), _version_tokens(b)
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if x[0] == 0 and y[0] == 0:
            return -1 if x[1] < y[1] else 1
        if x[0] == 0:
            return -1
        if y[0] == 0:
            return 1
        return -1 if x[1] < y[1] else 1
    if len(ta) == len(tb):
        return 0
    # One is a prefix of the other: a trailing pre-release tag sorts
    # below the bare release; otherwise the shorter one is earlier.
    longer = ta if len(ta) > len(tb) else tb
    extra_is_prerelease = longer[min(len(ta), len(tb))][0] == 1
    if extra_is_prerelease:
        return 1 if len(ta) < len(tb) else -1
    return -1 if len(ta) < len(tb) else 1


def _vuln_fixed_versions(vuln: dict, version: str, ecosystem: str | None = None):
    """(fixed_versions, has_unfixed_range) for one OSV vuln at `version`.

    Walks each `affected` entry's `ranges` events in order: an
    `introduced` event at or below the queried version opens the
    affected window, a `fixed` event at or below it closes it, and a
    `last_affected`/`limit` event bounds it. For every range still open
    at the queried version, the first `fixed` event above it is the
    version that closes the hole; ranges with no such event are
    reported via `has_unfixed_range` (e.g. only a `last_affected` is
    known, or no fix has been released yet). An entry with no
    `introduced` event is treated as affected from the start, per the
    OSV schema. Entries without `ranges` (a bare `versions` list) carry
    no fix information and are skipped, as are entries for a different
    ecosystem than the one queried (when the entry names one). The
    returned versions are deduplicated and sorted ascending, so the
    caller can suggest the highest one as the single upgrade target
    that closes every affected range.
    """
    fixed: list[str] = []
    unfixed = False
    for affected in vuln.get("affected", []) or []:
        pkg = affected.get("package") or {}
        entry_eco = pkg.get("ecosystem")
        if ecosystem is not None and entry_eco is not None and entry_eco != ecosystem:
            continue
        for rng in affected.get("ranges", []) or []:
            events = rng.get("events", []) or []
            introduced_seen = any("introduced" in e for e in events)
            # No introduced event: affected from the start.
            affected_now = not introduced_seen
            fix_after = None
            for ev in events:
                if "introduced" in ev:
                    affected_now = _version_cmp(ev["introduced"], version) <= 0
                elif "fixed" in ev:
                    if _version_cmp(ev["fixed"], version) <= 0:
                        affected_now = False
                    elif affected_now and fix_after is None:
                        fix_after = ev["fixed"]
                elif "last_affected" in ev:
                    affected_now = _version_cmp(ev["last_affected"], version) >= 0
                elif "limit" in ev:
                    if _version_cmp(ev["limit"], version) <= 0:
                        affected_now = False
            if affected_now:
                if fix_after is not None:
                    fixed.append(fix_after)
                else:
                    unfixed = True
    fixed = sorted(set(fixed), key=cmp_to_key(_version_cmp))
    return fixed, unfixed


def _parse_min_severity(value: str | None) -> int | None:
    """Rank for a `min_severity` filter value, or None when the value is
    invalid. A None input means "no filter" and is handled by the caller,
    not here. Accepts any case; "MED" is an alias for "MEDIUM"."""
    if value is None:
        return None
    label = _MIN_SEVERITY_ALIASES.get(value.strip().upper(), value.strip().upper())
    return _SEVERITY_RANKS.get(label)


def _dedupe_deps(deps: list) -> tuple[list, int]:
    """(unique_deps, cache_hits) for one audit run: exact (name, version)
    duplicates are dropped in first-seen order, so the same package@version
    is queried against OSV once per run even when several manifest entries
    reference it (e.g. a pin repeated in requirements.txt, or the same
    package in both `dependencies` and `devDependencies`). The cache is
    per-run only — OSV data changes, so nothing is persisted across runs."""
    seen = set()
    unique = []
    for dep in deps:
        if dep not in seen:
            seen.add(dep)
            unique.append(dep)
    return unique, len(deps) - len(unique)


@mcp.tool()
async def audit_dependencies(path: str, min_severity: str | None = None,
                             sarif_output: bool = False,
                             json_output: bool = False) -> str:
    """Audit a dependency manifest against the OSV vulnerability database.

    Supports Python (requirements.txt, Pipenv's `Pipfile.lock` and
    `Pipfile` pins), npm (package.json), Go
    modules (go.mod), and Maven (pom.xml, or a Gradle build script —
    `build.gradle` / `build.gradle.kts` — whose Java dependencies are
    Maven coordinates). Only pinned/exact versions
    are checked. Lockfiles
    resolve transitive dependencies too: `package-lock.json` (npm),
    `yarn.lock` (npm, v1 classic and Berry v2/3/4), `pnpm-lock.yaml`
    (npm, v6 + v9), `poetry.lock` (PyPI),
    `Cargo.lock` (crates.io), and `Pipfile.lock`
    (PyPI, `default` + `develop` sections; unpinned, editable, and
    git/path entries skipped) — so a
    vulnerability in a dependency-of-a-dependency is caught even when
    the direct manifest never names it. A `Pipfile`'s `[packages]` /
    `[dev-packages]` entries with an exact `==` pin are audited the
    same way; unpinned (`"*"`) and git/path entries are skipped. A CycloneDX SBOM (a JSON file
    with `bomFormat: CycloneDX`, or named `sbom.json`, `cyclonedx.json`,
    `bom.json`, or `*.cdx.json`) is audited too, and so is an SPDX 2.x
    SBOM (a JSON file with `spdxVersion: SPDX-2.x`, or named
    `spdx.json` / `*.spdx.json`, whose `packages` entries carry a
    `purl` external reference): each component is
    identified by its package URL, so one SBOM can mix Maven, npm,
    PyPI, Go, and crates.io components and each is queried against its
    own ecosystem. The same package@version is queried against OSV
    only once per run: duplicate manifest entries are served from a
    per-run cache and counted in the header. All distinct dependencies
    are queried in one `POST /v1/querybatch` call per ecosystem instead
    of one query per package, so a large manifest costs one round trip
    per ecosystem (with the same 429 retry behaviour as a single
    query; a failed batch counts every dep as a lookup failure).

    An SPDX SBOM is audited the same way as a CycloneDX one: a JSON
    file with `spdxVersion: SPDX-2.x`, or named `spdx.json` /
    `*.spdx.json`, whose `packages` entries carry a `purl` external
    reference. Packages named in `documentDescribes` are the audited
    project itself and are skipped, exactly like CycloneDX's
    `metadata.component`.

    Args:
        path: Path to a requirements.txt, package.json, go.mod, pom.xml,
            build.gradle / build.gradle.kts, lockfile (package-lock.json,
            yarn.lock, pnpm-lock.yaml, poetry.lock, Cargo.lock, Pipfile.lock),
            Pipfile, or
            CycloneDX / SPDX SBOM (.json).
        min_severity: Optional severity floor ("LOW", "MEDIUM"/"MED",
            "HIGH", "CRITICAL", any case). Vulnerabilities below the
            floor are hidden from the report and counted in the header,
            so noisy dependency trees can be triaged by severity.
            Each reported vulnerability is tagged with its CVSS band
            and score (e.g. `[HIGH 7.5]`); vulnerabilities with no
            CVSS score are tagged `[UNKNOWN]` and are hidden by any
            filter, since they cannot be shown to meet the floor.
            Each finding also carries fixed-version guidance from the
            OSV `affected` ranges: "upgrade to >= X" names the lowest
            version that closes every affected range for the queried
            version, or "no fixed version released" when an affected
            range has no fix yet; vulnerabilities without range data
            carry no guidance.
        sarif_output: Return the report as SARIF 2.1.0 JSON instead of
            the text report (one rule per vulnerability id, one result
            per package+vulnerability, CRITICAL/HIGH as `error`,
            MEDIUM as `warning`, LOW/UNKNOWN as `note`, locations
            pointing at the manifest file on the dependency's
            declaration line), for GitHub code scanning and other
            SARIF consumers. The `min_severity` filter applies first,
            so the SARIF carries only the vulnerabilities the text
            report would show. Cannot be combined with `json_output`.
        json_output: Return the report as machine-readable JSON instead
            of the text report — an object with `tool`, `path`,
            `ecosystems`, `dependencies_checked`, `vulnerable_packages`,
            `cache_hits`, `lookups_failed`, and `findings` (the finding
            dicts, passed through unchanged), plus `min_severity` and
            `filtered_out` only when a filter is in effect and
            `worst_severity_by_package` only when at least one finding
            survived it. Error paths return a JSON object with `tool`,
            `path`, and `error` instead of an `Error: ...` string.
            Cannot be combined with `sarif_output`.

    Returns:
        A report of known vulnerabilities (OSV/CVE ids and summaries).
        When at least one vulnerable package is found, the header includes
        a "Worst severity per package" block listing each vulnerable
        package's highest CVSS band, worst-first; ``sarif_output=True``
        maps the same data to ``worstSeverityByPackage`` in the SARIF run
        ``properties``.
    """
    if json_output and sarif_output:
        return json.dumps({"tool": "audit_dependencies", "path": path,
                           "error": "json_output and sarif_output cannot be "
                                    "combined: pick one report format"})
    if not os.path.isfile(path):
        if json_output:
            return json.dumps({"tool": "audit_dependencies", "path": path,
                               "error": f"file not found: {path}"})
        return f"Error: file not found: {path}"

    min_rank = None
    min_label = None
    if min_severity is not None:
        min_rank = _parse_min_severity(min_severity)
        if min_rank is None:
            if json_output:
                return json.dumps({
                    "tool": "audit_dependencies", "path": path,
                    "error": f"unknown min_severity: {min_severity!r}. "
                             "Use LOW, MEDIUM (or MED), HIGH, or CRITICAL.",
                })
            return (
                f"Error: unknown min_severity: {min_severity!r}. "
                "Use LOW, MEDIUM (or MED), HIGH, or CRITICAL."
            )
        min_label = _MIN_SEVERITY_ALIASES.get(
            min_severity.strip().upper(), min_severity.strip().upper()
        )

    name_lower = os.path.basename(path).lower()
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        text = fh.read()

    # Every input normalises to (name, version, ecosystem) triples, so
    # a multi-ecosystem SBOM flows through the same query/report path
    # as a single-ecosystem manifest.
    triples: list[tuple[str, str, str]] = []
    if name_lower == "package-lock.json":
        triples = [(n, v, "npm") for n, v in _parse_package_lock(text)]
    elif name_lower == "yarn.lock":
        triples = [(n, v, "npm") for n, v in _parse_yarn_lock(text)]
    elif name_lower == "pnpm-lock.yaml":
        triples = [(n, v, "npm") for n, v in _parse_pnpm_lock(text)]
    elif name_lower == "poetry.lock":
        triples = [(n, v, "PyPI") for n, v in _parse_toml_lock(text)]
    elif name_lower == "cargo.lock":
        triples = [(n, v, "crates.io") for n, v in _parse_toml_lock(text)]
    elif name_lower == "pipfile.lock":
        triples = [(n, v, "PyPI") for n, v in _parse_pipfile_lock(text)]
    elif name_lower == "pipfile":
        triples = [(n, v, "PyPI") for n, v in _parse_pipfile(text)]
    elif name_lower.endswith("package.json"):
        triples = [(n, v, "npm") for n, v in _parse_package_json(text)]
    elif name_lower == "go.mod":
        triples = [(n, v, "Go") for n, v in _parse_go_mod(text)]
    elif name_lower == "pom.xml":
        triples = [(n, v, "Maven") for n, v in _parse_pom_xml(text)]
    elif name_lower in ("build.gradle", "build.gradle.kts"):
        triples = [(n, v, "Maven") for n, v in _parse_gradle(text)]
    elif "requirements" in name_lower or name_lower.endswith(".txt"):
        triples = [(n, v, "PyPI") for n, v in _parse_requirements(text)]
    elif name_lower.endswith(".json"):
        try:
            sbom_data = json.loads(text)
        except json.JSONDecodeError:
            sbom_data = None
        if sbom_data is not None and _is_cyclonedx(sbom_data, name_lower):
            triples = list(_parse_cyclonedx_sbom(sbom_data))
        elif sbom_data is not None and _is_spdx(sbom_data, name_lower):
            triples = list(_parse_spdx_sbom(sbom_data))
        else:
            if json_output:
                return json.dumps({
                    "tool": "audit_dependencies", "path": path,
                    "error": f"Unsupported manifest: {name_lower}. "
                             "Provide a requirements.txt, package.json, go.mod, pom.xml, "
                             "build.gradle / build.gradle.kts, package-lock.json, yarn.lock, pnpm-lock.yaml, "
                             "poetry.lock, Cargo.lock, Pipfile.lock, Pipfile, or a CycloneDX or SPDX SBOM (.json).",
                })
            return (
                f"Unsupported manifest: {name_lower}. "
                "Provide a requirements.txt, package.json, go.mod, pom.xml, "
                "build.gradle / build.gradle.kts, package-lock.json, yarn.lock, pnpm-lock.yaml, "
                "poetry.lock, Cargo.lock, Pipfile.lock, Pipfile, or a CycloneDX or SPDX SBOM (.json)."
            )
    else:
        if json_output:
            return json.dumps({
                "tool": "audit_dependencies", "path": path,
                "error": f"Unsupported manifest: {name_lower}. "
                         "Provide a requirements.txt, package.json, go.mod, pom.xml, "
                         "build.gradle / build.gradle.kts, package-lock.json, yarn.lock, pnpm-lock.yaml, "
                         "poetry.lock, Cargo.lock, Pipfile.lock, Pipfile, or a CycloneDX or SPDX SBOM (.json).",
            })
        return (
            f"Unsupported manifest: {name_lower}. "
            "Provide a requirements.txt, package.json, go.mod, pom.xml, "
            "build.gradle / build.gradle.kts, package-lock.json, yarn.lock, pnpm-lock.yaml, "
            "poetry.lock, Cargo.lock, Pipfile.lock, Pipfile, or a CycloneDX or SPDX SBOM (.json)."
        )

    if not triples:
        if json_output:
            return json.dumps({
                "tool": "audit_dependencies", "path": path,
                "error": f"No pinned dependencies found in {path}. "
                         '(Only exact versions are checked: "pkg==1.2.3" for pip, '
                         '"1.2.3" for npm, a go.mod require line, a pom.xml '
                         "dependency with a groupId, artifactId, and version, or a "
                         "Gradle dependency with a pinned group:artifact:version; "
                         "lockfiles "
                         "contribute every package entry they contain, and a "
                         "Pipfile contributes its `==`-pinned entries; "
                         "SBOM components "
                         "need a package URL with a supported ecosystem and a version.)",
            })
        return (
            f"No pinned dependencies found in {path}. "
            '(Only exact versions are checked: "pkg==1.2.3" for pip, '
            '"1.2.3" for npm, a go.mod require line, a pom.xml '
            "dependency with a groupId, artifactId, and version, or a "
            "Gradle dependency with a pinned group:artifact:version; "
            "lockfiles "
            "contribute every package entry they contain, and a "
            "Pipfile contributes its `==`-pinned entries; "
            "SBOM components "
            "need a package URL with a supported ecosystem and a version.)"
        )

    triples = triples[:MAX_DEPS]
    unique_triples, cache_hits = _dedupe_deps(triples)

    # Group by ecosystem (first-seen order) — one querybatch call per
    # ecosystem, since a batch carries a single ecosystem per query.
    groups: dict[str, list] = {}
    for name, version, eco in unique_triples:
        groups.setdefault(eco, []).append((name, version))

    async with httpx.AsyncClient(
        timeout=HTTP_TIMEOUT, headers={"User-Agent": USER_AGENT}
    ) as client:
        # One querybatch call per ecosystem, not one query per package
        # — large manifests cost one round trip per ecosystem.
        results = []
        for eco, eco_deps in groups.items():
            for name, version, vulns in await _osv_querybatch(
                client, eco_deps, eco
            ):
                results.append((name, version, vulns, eco))

    vuln_blocks = []
    dep_findings = []
    errors = 0
    vuln_pkgs = 0
    filtered_out = 0
    for name, version, vulns, eco in results:
        if vulns is None:
            errors += 1
            continue
        if not vulns:
            continue
        kept = []
        for v in vulns:
            label, score = _vuln_severity(v)
            if min_rank is not None and _SEVERITY_RANKS[label] < min_rank:
                filtered_out += 1
                continue
            kept.append((v, label, score))
        if not kept:
            continue
        vuln_pkgs += 1
        ids = []
        for v, label, score in kept[:10]:
            vid = v.get("id", "?")
            aliases = ", ".join(v.get("aliases", [])[:3])
            summary = v.get("summary", "").strip()
            tag = f" [{label} {score:g}]" if score is not None else f" [{label}]"
            vuln_label = f"{vid}" + (f" ({aliases})" if aliases else "") + tag
            fixed, unfixed = _vuln_fixed_versions(v, version, eco)
            if fixed:
                # The highest fixed version closes every affected range.
                guidance_text = f"upgrade to >= {fixed[-1]}"
            elif unfixed:
                guidance_text = "no fixed version released"
            else:
                guidance_text = ""
            guidance = f" — {guidance_text}" if guidance_text else ""
            ids.append(
                f"      - {vuln_label}"
                + (f": {summary}" if summary else "")
                + guidance
            )
            dep_findings.append({
                "name": name,
                "version": version,
                "ecosystem": eco,
                "id": vid,
                "label": label,
                "score": score,
                "summary": summary,
                "aliases": list(v.get("aliases", []) or []),
                "guidance": guidance_text,
                "fixed": fixed[-1] if fixed else None,
            })
        vuln_blocks.append(
            f"  [!] {name}=={version}  -> {len(kept)} known vuln(s)\n" + "\n".join(ids)
        )

    ecosystems = list(groups)
    eco_label = "Ecosystem" if len(ecosystems) == 1 else "Ecosystems"
    header = (
        f"Dependency audit of {path}\n"
        f"{eco_label}: {', '.join(ecosystems)}\n"
        f"Dependencies checked: {len(unique_triples)}\n"
        f"Vulnerable packages: {vuln_pkgs}"
    )
    if vuln_pkgs > 0:
        worst_lines = []
        for name, version, label, score in _worst_severity_per_package(dep_findings):
            line = f"  {name}=={version}: {label}"
            if score is not None:
                line += f" ({score:g})"
            worst_lines.append(line)
        header += "\nWorst severity per package:\n" + "\n".join(worst_lines)
    if min_label is not None:
        header += f"\nMinimum severity: {min_label}"
    if filtered_out:
        header += f"\nVulnerabilities hidden by filter: {filtered_out}"
    if cache_hits:
        header += f"\nOSV cache hits: {cache_hits}"
    if errors:
        header += f"\nLookups failed (network): {errors}"
    if json_output:
        return json.dumps(_report_json_dependencies(
            path, dep_findings, len(unique_triples), vuln_pkgs,
            ecosystems, cache_hits, errors,
            min_severity=min_label, filtered_out=filtered_out), indent=2)
    if sarif_output:
        return json.dumps(_report_sarif_dependencies(
            path, text, dep_findings, len(unique_triples), vuln_pkgs,
            ecosystems, cache_hits, errors,
            min_severity=min_label, filtered_out=filtered_out), indent=2)
    if not vuln_blocks:
        return header + "\n\nNo known vulnerabilities found. [OK]"
    return header + "\n\n" + "\n\n".join(vuln_blocks)


# ---------------------------------------------------------------------------
# Tool 3: Have I Been Pwned password check (k-anonymity, keyless)
# ---------------------------------------------------------------------------

HIBP_RANGE = "https://api.pwnedpasswords.com/range/"
HIBP_MAX_ATTEMPTS = 3  # initial request + 2 retries on transient network failures
HIBP_CACHE_TTL_SECONDS = 300  # 5 min: breach counts change slowly, so a
# short cache is safe and saves repeat range requests in the long-lived
# server process (e.g. a batch re-checked, or the same password checked
# twice in a row).
# prefix -> (expires_at_monotonic, {suffix: breach count}). In-memory
# only: a server restart starts cold. Error responses are never cached,
# so a failed lookup is retried on the next call.
_HIBP_PREFIX_CACHE: dict[str, tuple[float, dict[str, int]]] = {}


async def _hibp_suffix_counts(client, prefix: str):
    """(suffix -> breach count, error) for one HIBP range-prefix lookup.

    Shared by the single and batch password checks so both get the same
    retry behaviour: transient network failures (`httpx.RequestError`)
    are retried twice with full-jitter backoff (up to 1s, then up to
    2s); HTTP error statuses are not retried. Malformed response lines
    are ignored, matching the single-check parser. Returns (None,
    error_string) on failure.

    Successful responses are cached per prefix for
    `HIBP_CACHE_TTL_SECONDS`, so repeated checks of passwords sharing
    a prefix skip the network entirely until the entry expires.
    """
    cached = _HIBP_PREFIX_CACHE.get(prefix)
    if cached is not None and cached[0] > time.monotonic():
        return cached[1], None

    resp = None
    for attempt in range(HIBP_MAX_ATTEMPTS):
        try:
            resp = await client.get(HIBP_RANGE + prefix)
            break
        except httpx.RequestError as exc:
            if attempt == HIBP_MAX_ATTEMPTS - 1:
                return None, (
                    f"Error: could not reach HIBP "
                    f"({exc.__class__.__name__}: {exc})."
                )
            # Transient network failure: full-jitter backoff before retrying.
            await asyncio.sleep(random.uniform(0, 2 ** attempt))

    # The loop either breaks with a response or returns the error above.
    if resp.status_code != 200:
        return None, f"HIBP returned HTTP {resp.status_code}."

    counts = {}
    for line in resp.text.splitlines():
        h, _, c = line.partition(":")
        try:
            counts[h.strip().upper()] = int(c.strip())
        except ValueError:
            continue
    _HIBP_PREFIX_CACHE[prefix] = (
        time.monotonic() + HIBP_CACHE_TTL_SECONDS, counts)
    return counts, None


@mcp.tool()
async def check_pwned_password(password: str) -> str:
    """Check whether a password appears in known data breaches.

    Uses the Have I Been Pwned range API with k-anonymity: only the first
    5 characters of the password's SHA-1 hash are ever sent over the
    network, so the password itself is never transmitted.

    Args:
        password: The password to check.

    Returns:
        Whether the password was found in breaches and how many times.
        Transient network failures (`httpx.RequestError`) are retried
        twice with full-jitter backoff (up to 1s, then up to 2s) before
        reporting an error; HTTP error statuses are not retried.
        Successful range responses are cached per hash prefix for 5
        minutes, so re-checking the same password (or another sharing
        its prefix) skips the network.
    """
    if not password:
        return "Error: empty password."

    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    async with httpx.AsyncClient(
        timeout=HTTP_TIMEOUT,
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    ) as client:
        counts, error = await _hibp_suffix_counts(client, prefix)
    if error is not None:
        return error
    count = counts.get(suffix, 0)

    if count == 0:
        return (
            "Good news: this password was NOT found in any known breach. [OK]\n"
            "(Only the SHA-1 prefix was sent; the password never left this machine.)"
        )
    return (
        f"WARNING: this password has appeared in known breaches {count:,} times. [!]\n"
        "Do not use it. Choose a unique, strong password and enable MFA.\n"
        "(Only the SHA-1 prefix was sent; the password never left this machine.)"
    )


@mcp.tool()
async def check_pwned_passwords(passwords: list[str]) -> str:
    """Check a list of passwords against known breaches, in one call.

    Same k-anonymity model as `check_pwned_password`: only the first 5
    characters of each password's SHA-1 hash are sent, and the match is
    found locally. Passwords sharing a hash prefix are looked up once —
    one range request per distinct prefix, in first-seen order — so a
    batch with duplicate or prefix-colliding entries costs fewer
    requests than one call per password. Successful range responses are
    also cached per prefix for 5 minutes, so a later call re-checking
    any of these passwords skips the network. Each password still gets
    its own summary line, and per-prefix lookup failures (network or
    HTTP error) are reported on that prefix's lines instead of failing
    the whole batch.

    Args:
        passwords: The passwords to check.

    Returns:
        A header line with breached/clean/error counts, then exactly
        one summary line per password, in input order, numbered
        ("Password 1: ...") — passwords themselves never appear in the
        output, only their position in the list.
    """
    if not passwords:
        return "Error: no passwords given."

    # Group by hash prefix (first-seen order) so one range request
    # serves every password sharing a prefix; empty entries get an
    # error line without any network call.
    groups: dict[str, list[tuple[int, str]]] = {}
    lines: dict[int, str] = {}
    for idx, password in enumerate(passwords, start=1):
        if not password:
            lines[idx] = f"Password {idx}: Error: empty password."
            continue
        sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        groups.setdefault(sha1[:5], []).append((idx, sha1[5:]))

    async with httpx.AsyncClient(
        timeout=HTTP_TIMEOUT,
        headers={"User-Agent": USER_AGENT, "Add-Padding": "true"},
    ) as client:
        for prefix, members in groups.items():
            counts, error = await _hibp_suffix_counts(client, prefix)
            for idx, suffix in members:
                if error is not None:
                    lines[idx] = f"Password {idx}: {error}"
                elif counts.get(suffix, 0) > 0:
                    lines[idx] = (
                        f"Password {idx}: WARNING — appeared in known "
                        f"breaches {counts[suffix]:,} times. Do not use it. [!]"
                    )
                else:
                    lines[idx] = (
                        f"Password {idx}: NOT found in any known breach. [OK]"
                    )

    breached = sum("WARNING" in line for line in lines.values())
    clean = sum("[OK]" in line for line in lines.values())
    errors = len(lines) - breached - clean
    header = (
        f"Password breach check: {len(passwords)} checked "
        f"({breached} breached, {clean} clean, {errors} errors)"
    )
    body = "\n".join(lines[idx] for idx in range(1, len(passwords) + 1))
    return header + "\n" + body + (
        "\n(Only SHA-1 prefixes were sent; the passwords never left "
        "this machine.)"
    )


@mcp.tool()
async def check_pwned_passwords_file(path: str) -> str:
    """Audit a file of passwords (one per line) against known breaches.

    Same k-anonymity model as `check_pwned_passwords`: the file is
    read locally and only the first 5 characters of each password's
    SHA-1 hash are sent, so no password ever leaves this machine.
    Blank lines (empty or whitespace-only) are skipped and not
    counted; the result is the batch report verbatim — a header line
    with breached/clean/error counts, then one numbered summary line
    per password, in file order.

    Args:
        path: Filesystem path to a UTF-8 text file with one password
            per line (e.g. an exported leaked-credential list).

    Returns:
        The batch breach report, or an "Error: ..." string when the
        path is empty, the file cannot be read, or it holds no
        passwords. The file path may appear in error messages; the
        passwords themselves never appear in the output.
    """
    if not path or not str(path).strip():
        return "Error: password file path cannot be empty."
    if os.path.isdir(path):
        return f"Error: expected a file but found a directory: {path}"
    if not os.path.isfile(path):
        return f"Error: password file not found: {path}"

    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw_text = fh.read()
    except (OSError, UnicodeError) as exc:
        return f"Error: unable to read password file '{path}': {exc}"

    passwords = [line for line in raw_text.splitlines() if line.strip()]
    if not passwords:
        return "Error: no passwords found in file."

    return await check_pwned_passwords(passwords)


# ---------------------------------------------------------------------------
# Prompt: one-shot codebase audit
# ---------------------------------------------------------------------------

def audit_this_codebase_prompt(path: str = ".", manifest: str | None = None) -> str:
    """Prompt template chaining GuardX's tools into a one-shot audit.

    Registered as an MCP prompt when the installed SDK supports
    `mcp.prompt()` (FastMCP 1.x does); on SDKs without prompt support
    the plain function is still importable and returns the same text,
    so the template is testable without a running server. The prompt
    tells the client to run `scan_secrets` first, then
    `audit_dependencies` on the project's manifest, then write a
    remediation summary — secrets first (HIGH before MED/LOW),
    vulnerabilities second — using only masked previews, never
    pasting a real secret or password into its answer.
    """
    manifest_text = manifest or (
        "the project's dependency manifest "
        "(requirements.txt, package.json, go.mod, or a lockfile)"
    )
    return (
        f"Audit this codebase for security issues: {path}\n\n"
        "Work through these steps in order, using only the GuardX tools:\n\n"
        "1. Run `scan_secrets` on the codebase path above. Note every "
        "finding's file, line, type, and severity, and the report's "
        "per-severity counts and unique-secrets count.\n"
        "2. Run `audit_dependencies` on " + manifest_text + ". Note "
        "every vulnerable package, its CVE/GHSA ids, and the CVSS band "
        "and score of each vulnerability.\n"
        "3. Write a remediation summary, in this order:\n"
        "   a. Secrets to rotate immediately (HIGH findings first, then "
        "MED, then LOW) — one line per finding: file, line, type.\n"
        "   b. Dependencies to upgrade — one line per package: name, "
        "pinned version, and its highest-severity vulnerability.\n"
        "   c. Anything that looks like a false positive, and why.\n\n"
        "Rules: quote only masked previews from the tool output — never "
        "paste a real secret, token, or password into your answer. Do "
        "not change any file; this audit is read-only. If a tool "
        "reports a network or lookup failure, say so plainly instead "
        "of claiming that area is clean."
    )


try:
    audit_this_codebase_prompt = mcp.prompt()(audit_this_codebase_prompt)  # type: ignore[attr-defined]
except AttributeError:
    pass


if __name__ == "__main__":
    mcp.run()
