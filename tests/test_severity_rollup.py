"""Unit tests for the per-package severity rollup in `audit_dependencies`.

`mcp` and `httpx` are not installed in this environment (and we do not
install packages to run tests), so this suite stubs both modules in
`sys.modules` before importing `server.py`, following the same pattern as
`tests/test_min_severity.py`.  The stub `FastMCP.tool()` returns the
decorated function unchanged, exactly like FastMCP 1.x does.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path


# ---------------------------------------------------------------------------
# Module stubs (idempotent — shared sentinel guards against double-install)
# ---------------------------------------------------------------------------

_STUB_SENTINEL = "__guardx_test_stubs_installed__"


def _install_stubs() -> None:
    if getattr(sys, _STUB_SENTINEL, False):
        return
    httpx = types.ModuleType("httpx")

    class RequestError(Exception):
        pass

    class AsyncClient:  # pragma: no cover
        def __init__(self, *args, **kwargs):
            raise AssertionError("test must patch httpx.AsyncClient")

    httpx.RequestError = RequestError
    httpx.AsyncClient = AsyncClient
    sys.modules["httpx"] = httpx

    mcp = types.ModuleType("mcp")
    server_pkg = types.ModuleType("mcp.server")
    fastmcp_mod = types.ModuleType("mcp.server.fastmcp")

    class FastMCP:
        def __init__(self, name: str):
            self.name = name

        def tool(self):
            def deco(fn):
                return fn
            return deco

        def run(self):  # pragma: no cover
            raise AssertionError("tests must not start the server")

    fastmcp_mod.FastMCP = FastMCP
    server_pkg.fastmcp = fastmcp_mod
    mcp.server = server_pkg
    sys.modules["mcp"] = mcp
    sys.modules["mcp.server"] = server_pkg
    sys.modules["mcp.server.fastmcp"] = fastmcp_mod
    setattr(sys, _STUB_SENTINEL, True)


_install_stubs()

REPO_ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location(
    "guardx_server_severity_rollup", REPO_ROOT / "server.py"
)
assert _spec and _spec.loader
guardx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guardx)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status_code: int = 200, payload: dict | None = None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {"vulns": []}
        self.headers = {}

    def json(self):
        return self._payload


class FakeClient:
    """Answers querybatch POSTs from a ``name -> [vuln]`` mapping."""

    def __init__(self, vulns_by_name=None):
        self.vulns_by_name = vulns_by_name or {}

    async def post(self, url: str, json: dict):
        if "queries" in json:
            return FakeResponse(payload={"results": [
                {"vulns": self.vulns_by_name.get(q["package"]["name"], [])}
                for q in json["queries"]
            ]})
        name = json["package"]["name"]
        return FakeResponse(payload={"vulns": self.vulns_by_name.get(name, [])})


def run(coro):
    return asyncio.run(coro)


def _audit(tmp_path, vulns_by_name, text="requests==2.28.0\n", **kwargs):
    """Write a requirements.txt, patch httpx, run audit_dependencies."""
    class PatchedClient:
        client = None

        def __init__(self, *args, **kwargs):
            PatchedClient.client = FakeClient(vulns_by_name)

        async def __aenter__(self):
            return PatchedClient.client

        async def __aexit__(self, *exc):
            return False

    httpx_stub = sys.modules["httpx"]
    orig = httpx_stub.AsyncClient
    httpx_stub.AsyncClient = PatchedClient
    try:
        manifest = tmp_path / "requirements.txt"
        manifest.write_text(text)
        return run(guardx.audit_dependencies(str(manifest), **kwargs))
    finally:
        httpx_stub.AsyncClient = orig


def _vuln(vid, score=None, summary="test vuln"):
    """Build a minimal OSV vuln dict."""
    vuln = {"id": vid, "summary": summary}
    if score is not None:
        vuln["severity"] = [{"type": "CVSS_V3", "score": str(score)}]
    return vuln


# ---------------------------------------------------------------------------
# Direct unit tests for _worst_severity_per_package
# ---------------------------------------------------------------------------

def test_worst_severity_per_package_ordering_and_unknown():
    """Worst-first ordering, UNKNOWN lands last, unscored shows None score."""
    findings = [
        {"name": "pkgA", "version": "1.0", "label": "HIGH",    "score": 7.5},
        {"name": "pkgA", "version": "1.0", "label": "LOW",     "score": 2.0},
        {"name": "pkgB", "version": "2.0", "label": "CRITICAL","score": 9.8},
        {"name": "pkgC", "version": "0.1", "label": "UNKNOWN", "score": None},
    ]
    result = guardx._worst_severity_per_package(findings)
    # pkgB (CRITICAL) first, then pkgA (HIGH), then pkgC (UNKNOWN)
    assert result[0] == ("pkgB", "2.0", "CRITICAL", 9.8)
    assert result[1] == ("pkgA", "1.0", "HIGH", 7.5)
    assert result[2] == ("pkgC", "0.1", "UNKNOWN", None)


def test_worst_severity_per_package_tie_break_by_name():
    """Same band → sorted alphabetically by name."""
    findings = [
        {"name": "zlib",     "version": "1.0", "label": "HIGH", "score": 7.5},
        {"name": "aiohttp",  "version": "3.0", "label": "HIGH", "score": 7.5},
        {"name": "requests", "version": "2.0", "label": "HIGH", "score": 7.5},
    ]
    result = guardx._worst_severity_per_package(findings)
    names = [r[0] for r in result]
    assert names == ["aiohttp", "requests", "zlib"]


def test_worst_severity_per_package_score_tiebreak():
    """Within the same band, the higher score wins."""
    findings = [
        {"name": "pkg", "version": "1.0", "label": "HIGH", "score": 7.1},
        {"name": "pkg", "version": "1.0", "label": "HIGH", "score": 8.9},
        {"name": "pkg", "version": "1.0", "label": "HIGH", "score": 7.5},
    ]
    result = guardx._worst_severity_per_package(findings)
    assert len(result) == 1
    assert result[0] == ("pkg", "1.0", "HIGH", 8.9)


def test_worst_severity_per_package_all_unknown():
    """A package with only unscored vulns is UNKNOWN with score None."""
    findings = [
        {"name": "pkg", "version": "1.0", "label": "UNKNOWN", "score": None},
        {"name": "pkg", "version": "1.0", "label": "UNKNOWN", "score": None},
    ]
    result = guardx._worst_severity_per_package(findings)
    assert result == [("pkg", "1.0", "UNKNOWN", None)]


def test_worst_severity_per_package_empty():
    assert guardx._worst_severity_per_package([]) == []


# ---------------------------------------------------------------------------
# Text-report rollup block
# ---------------------------------------------------------------------------

def test_rollup_block_two_packages_worst_first(tmp_path):
    """CRITICAL package appears before HIGH package; exact line format."""
    vulns = {
        "requests": [_vuln("CVE-A", 9.8)],
        "flask":    [_vuln("CVE-B", 7.5)],
    }
    out = _audit(
        tmp_path, vulns,
        text="requests==2.28.0\nflask==2.0.1\n",
    )
    assert "Worst severity per package:" in out
    lines = out.splitlines()
    idx = next(i for i, l in enumerate(lines) if "Worst severity per package:" in l)
    pkg_lines = lines[idx + 1 : idx + 3]
    assert pkg_lines[0] == "  requests==2.28.0: CRITICAL (9.8)"
    assert pkg_lines[1] == "  flask==2.0.1: HIGH (7.5)"


def test_rollup_block_unscored_package_no_parentheses(tmp_path):
    """An UNKNOWN-only package shows label with no score in parentheses."""
    out = _audit(tmp_path, {"requests": [_vuln("CVE-X")]})
    assert "Worst severity per package:" in out
    lines = out.splitlines()
    idx = next(i for i, l in enumerate(lines) if "Worst severity per package:" in l)
    assert lines[idx + 1] == "  requests==2.28.0: UNKNOWN"
    assert "(" not in lines[idx + 1]


def test_rollup_block_multiple_vulns_rolls_up_to_worst(tmp_path):
    """Multiple vulns on one package → only the worst band/score shown."""
    vulns = {"requests": [_vuln("CVE-H", 7.5), _vuln("CVE-L", 2.0)]}
    out = _audit(tmp_path, vulns)
    lines = out.splitlines()
    idx = next(i for i, l in enumerate(lines) if "Worst severity per package:" in l)
    assert lines[idx + 1] == "  requests==2.28.0: HIGH (7.5)"


def test_rollup_block_tie_break_alphabetical(tmp_path):
    """Two packages in the same band are listed alphabetically by name."""
    vulns = {
        "zlib":     [_vuln("CVE-Z", 7.5)],
        "aiohttp":  [_vuln("CVE-A", 7.5)],
    }
    out = _audit(
        tmp_path, vulns,
        text="zlib==1.2.11\naiohttp==3.8.0\n",
    )
    lines = out.splitlines()
    idx = next(i for i, l in enumerate(lines) if "Worst severity per package:" in l)
    assert "aiohttp" in lines[idx + 1]
    assert "zlib" in lines[idx + 2]


def test_clean_scan_has_no_rollup_block(tmp_path):
    """A clean scan must not contain the rollup header."""
    out = _audit(tmp_path, {})
    assert "Worst severity per package" not in out
    assert "No known vulnerabilities found. [OK]" in out


# ---------------------------------------------------------------------------
# Rollup interacts correctly with min_severity filter
# ---------------------------------------------------------------------------

def test_rollup_fully_filtered_package_absent(tmp_path):
    """A package filtered out entirely does not appear in the rollup."""
    vulns = {"requests": [_vuln("CVE-L", 2.0)]}  # LOW only
    out = _audit(tmp_path, vulns, min_severity="HIGH")
    assert "Worst severity per package" not in out
    assert "No known vulnerabilities found. [OK]" in out
    assert "Vulnerabilities hidden by filter: 1" in out


def test_rollup_partially_filtered_shows_kept_band(tmp_path):
    """A package with HIGH kept and LOW hidden shows HIGH in rollup."""
    vulns = {"requests": [_vuln("CVE-H", 7.5), _vuln("CVE-L", 2.0)]}
    out = _audit(tmp_path, vulns, min_severity="HIGH")
    assert "Worst severity per package:" in out
    lines = out.splitlines()
    idx = next(i for i, l in enumerate(lines) if "Worst severity per package:" in l)
    assert lines[idx + 1] == "  requests==2.28.0: HIGH (7.5)"
    assert "Vulnerabilities hidden by filter: 1" in out


# ---------------------------------------------------------------------------
# Rollup block appears before optional filter/cache/error lines
# ---------------------------------------------------------------------------

def test_rollup_block_before_min_severity_line(tmp_path):
    """'Worst severity per package' appears before 'Minimum severity'."""
    vulns = {"requests": [_vuln("CVE-H", 7.5), _vuln("CVE-L", 2.0)]}
    out = _audit(tmp_path, vulns, min_severity="HIGH")
    idx_worst = out.index("Worst severity per package:")
    idx_min   = out.index("Minimum severity:")
    assert idx_worst < idx_min


# ---------------------------------------------------------------------------
# SARIF output: worstSeverityByPackage property
# ---------------------------------------------------------------------------

def test_sarif_worst_severity_by_package_present(tmp_path):
    """SARIF run properties carry worstSeverityByPackage with correct data."""
    vulns = {
        "requests": [_vuln("CVE-A", 9.8)],
        "flask":    [_vuln("CVE-B", 7.5)],
    }
    out = _audit(
        tmp_path, vulns,
        text="requests==2.28.0\nflask==2.0.1\n",
        sarif_output=True,
    )
    data = json.loads(out)
    props = data["runs"][0]["properties"]
    assert "worstSeverityByPackage" in props
    wsbp = props["worstSeverityByPackage"]
    assert wsbp["requests==2.28.0"] == {"label": "CRITICAL", "score": 9.8}
    assert wsbp["flask==2.0.1"] == {"label": "HIGH", "score": 7.5}


def test_sarif_worst_severity_unscored_has_no_score_key(tmp_path):
    """An UNKNOWN-only package's entry has 'label' but no 'score' key."""
    out = _audit(tmp_path, {"requests": [_vuln("CVE-X")]}, sarif_output=True)
    data = json.loads(out)
    wsbp = data["runs"][0]["properties"]["worstSeverityByPackage"]
    entry = wsbp["requests==2.28.0"]
    assert entry == {"label": "UNKNOWN"}
    assert "score" not in entry


def test_sarif_clean_scan_no_worst_severity_key(tmp_path):
    """A clean SARIF run has no worstSeverityByPackage key."""
    out = _audit(tmp_path, {}, sarif_output=True)
    data = json.loads(out)
    props = data["runs"][0]["properties"]
    assert "worstSeverityByPackage" not in props


def test_sarif_worst_severity_filtered_shows_kept_only(tmp_path):
    """With min_severity=HIGH the SARIF rollup reflects only kept vulns."""
    vulns = {"requests": [_vuln("CVE-H", 7.5), _vuln("CVE-L", 2.0)]}
    out = _audit(tmp_path, vulns, min_severity="HIGH", sarif_output=True)
    data = json.loads(out)
    wsbp = data["runs"][0]["properties"]["worstSeverityByPackage"]
    assert wsbp["requests==2.28.0"] == {"label": "HIGH", "score": 7.5}
