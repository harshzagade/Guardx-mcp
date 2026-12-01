"""Unit tests for the SARIF 2.1.0 output mode of `audit_dependencies`.

With `sarif_output=True` the report is emitted as SARIF JSON (one rule
per vulnerability id, one result per package+vulnerability,
CRITICAL/HIGH→error / MEDIUM→warning / LOW/UNKNOWN→note, locations
pointing at the manifest file on the dependency's declaration line) for
GitHub code scanning and other SARIF consumers. `mcp` and `httpx` are
stubbed exactly like the other suites — no packages are installed to
run these tests.
"""

from __future__ import annotations

import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path


# ---------------------------------------------------------------------------
# Module stubs (same shape as tests/test_min_severity.py)
# ---------------------------------------------------------------------------

_STUB_SENTINEL = "__guardx_test_stubs_installed__"


def _install_stubs() -> None:
    if getattr(sys, _STUB_SENTINEL, False):
        return
    httpx = types.ModuleType("httpx")

    class RequestError(Exception):
        pass

    class AsyncClient:  # pragma: no cover - replaced by monkeypatching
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
                return fn  # FastMCP 1.x returns the function unchanged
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
    "guardx_server_sarif_deps", REPO_ROOT / "server.py"
)
assert _spec and _spec.loader
guardx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guardx)


# ---------------------------------------------------------------------------
# Fakes (same shape as tests/test_min_severity.py)
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status_code: int = 200, payload: dict | None = None,
                 headers: dict | None = None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {"vulns": []}
        self.headers = headers or {}

    def json(self):
        return self._payload


class FakeClient:
    """Returns per-package vuln lists from a name -> [vuln] mapping."""

    def __init__(self, vulns_by_name=None):
        self.vulns_by_name = vulns_by_name or {}
        self.posts = []

    async def post(self, url: str, json: dict):
        self.posts.append((url, json))
        if "queries" in json:
            # querybatch: one result per query, in query order.
            return FakeResponse(payload={"results": [
                {"vulns": self.vulns_by_name.get(q["package"]["name"], [])}
                for q in json["queries"]]})
        name = json["package"]["name"]
        return FakeResponse(payload={"vulns": self.vulns_by_name.get(name, [])})


def run(coro):
    return asyncio.run(coro)


def _audit(tmp_path, vulns_by_name, text="requests==2.28.0\n", **kwargs):
    """Run audit_dependencies against a fake OSV client; return the report."""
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


def _sarif(tmp_path, vulns_by_name, **kwargs):
    return json.loads(_audit(tmp_path, vulns_by_name,
                             sarif_output=True, **kwargs))


def _vuln(vid, score=None, summary="test vuln", aliases=None, affected=None):
    vuln = {"id": vid, "summary": summary}
    if score is not None:
        vuln["severity"] = [{"type": "CVSS_V3", "score": str(score)}]
    if aliases:
        vuln["aliases"] = aliases
    if affected is not None:
        vuln["affected"] = affected
    return vuln


def _affected_fixed(package="requests", ecosystem="PyPI",
                    introduced="0", fixed="2.28.1"):
    return [{"package": {"name": package, "ecosystem": ecosystem},
             "ranges": [{"type": "ECOSYSTEM", "events": [
                 {"introduced": introduced}, {"fixed": fixed}]}]}]


# ---------------------------------------------------------------------------
# SARIF shape
# ---------------------------------------------------------------------------

MIXED = {
    "requests": [
        _vuln("GHSA-aaaa-bbbb-cccc", 9.8, "critical flaw",
              aliases=["CVE-2023-0001"]),
        _vuln("CVE-2023-0002", 7.5, "high flaw"),
        _vuln("CVE-2023-0003", 5.0, "medium flaw"),
        _vuln("CVE-2023-0004", 2.0, "low flaw"),
        _vuln("CVE-2023-0005", None, "unscored flaw"),
    ],
}


def test_shape_levels_and_locations(tmp_path):
    doc = _sarif(tmp_path, MIXED,
                 text="requests==2.28.0\nurllib3==1.26.0\n")
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "GuardX"
    assert len(run["results"]) == 5
    by_rule = {r["ruleId"]: r for r in run["results"]}
    assert by_rule["GHSA-aaaa-bbbb-cccc"]["level"] == "error"
    assert by_rule["CVE-2023-0002"]["level"] == "error"
    assert by_rule["CVE-2023-0003"]["level"] == "warning"
    assert by_rule["CVE-2023-0004"]["level"] == "note"
    assert by_rule["CVE-2023-0005"]["level"] == "note"
    # Message names the package pin, the CVSS band/score and the summary.
    msg = by_rule["CVE-2023-0002"]["message"]["text"]
    assert msg.startswith("requests==2.28.0 [HIGH 7.5]: high flaw")
    assert by_rule["CVE-2023-0005"]["message"]["text"].startswith(
        "requests==2.28.0 [UNKNOWN]: unscored flaw")
    # Locations point at the manifest file, on the declaration line.
    loc = by_rule["CVE-2023-0002"]["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"] == "requirements.txt"
    assert loc["region"]["startLine"] == 1
    # Per-result properties carry the finding's coordinates.
    props = by_rule["GHSA-aaaa-bbbb-cccc"]["properties"]
    assert props["package"] == "requests"
    assert props["version"] == "2.28.0"
    assert props["ecosystem"] == "PyPI"
    assert props["aliases"] == ["CVE-2023-0001"]
    assert props["cvssScore"] == 9.8
    assert "fixedVersion" not in props  # no affected ranges on this vuln
    # Run properties carry the audit counts.
    run_props = run["properties"]
    assert run_props["dependenciesChecked"] == 2
    assert run_props["vulnerablePackages"] == 1
    assert run_props["ecosystems"] == ["PyPI"]
    assert run_props["cacheHits"] == 0
    assert run_props["lookupsFailed"] == 0
    assert "minSeverity" not in run_props


def test_one_rule_per_vuln_id_across_packages(tmp_path):
    vulns = {
        "requests": [_vuln("CVE-2023-0002", 7.5, "shared flaw")],
        "urllib3": [_vuln("CVE-2023-0002", 7.5, "shared flaw")],
    }
    doc = _sarif(tmp_path, vulns,
                 text="requests==2.28.0\nurllib3==1.26.0\n")
    run = doc["runs"][0]
    assert len(run["results"]) == 2
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 1
    assert rules[0]["id"] == "CVE-2023-0002"
    assert rules[0]["defaultConfiguration"]["level"] == "error"
    assert rules[0]["helpUri"] == (
        "https://osv.dev/vulnerability/CVE-2023-0002")
    assert rules[0]["shortDescription"]["text"] == (
        "CVE-2023-0002: shared flaw")
    # The second package's result points at its own declaration line.
    locs = sorted(
        r["locations"][0]["physicalLocation"]["region"]["startLine"]
        for r in run["results"])
    assert locs == [1, 2]


def test_clean_scan_is_valid_empty_sarif(tmp_path):
    doc = _sarif(tmp_path, {})
    run = doc["runs"][0]
    assert run["results"] == []
    assert run["tool"]["driver"]["rules"] == []
    assert run["properties"]["dependenciesChecked"] == 1
    assert run["properties"]["vulnerablePackages"] == 0


def test_min_severity_filter_applies_to_sarif(tmp_path):
    doc = _sarif(tmp_path, MIXED, min_severity="HIGH")
    run = doc["runs"][0]
    assert {r["ruleId"] for r in run["results"]} == {
        "GHSA-aaaa-bbbb-cccc", "CVE-2023-0002"}
    assert len(run["tool"]["driver"]["rules"]) == 2
    assert run["properties"]["minSeverity"] == "HIGH"
    assert run["properties"]["filteredOut"] == 3


def test_fixed_version_guidance_in_message_and_properties(tmp_path):
    vulns = {"requests": [
        _vuln("CVE-2023-0002", 7.5, "high flaw",
              affected=_affected_fixed(fixed="2.28.1")),
        _vuln("CVE-2023-0006", 7.5, "unfixed flaw",
              affected=[{"package": {"name": "requests",
                                     "ecosystem": "PyPI"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [
                             {"introduced": "0"},
                             {"last_affected": "2.28.0"}]}]}]),
    ]}
    doc = _sarif(tmp_path, vulns)
    by_rule = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
    assert by_rule["CVE-2023-0002"]["message"]["text"].endswith(
        " — upgrade to >= 2.28.1")
    assert by_rule["CVE-2023-0002"]["properties"]["fixedVersion"] == "2.28.1"
    assert by_rule["CVE-2023-0006"]["message"]["text"].endswith(
        " — no fixed version released")
    assert "fixedVersion" not in by_rule["CVE-2023-0006"]["properties"]


def test_error_paths_stay_text(tmp_path):
    out = run(guardx.audit_dependencies(
        str(tmp_path / "missing.txt"), sarif_output=True))
    assert out.startswith("Error: file not found")
    (tmp_path / "requirements.txt").write_text("requests==2.28.0\n")
    out = run(guardx.audit_dependencies(
        str(tmp_path / "requirements.txt"), min_severity="severe",
        sarif_output=True))
    assert out.startswith("Error: unknown min_severity")


def test_text_report_unchanged_without_flag(tmp_path):
    out = _audit(tmp_path, MIXED)
    assert out.startswith("Dependency audit of")
    assert "CVE-2023-0002" in out
    assert "requests==2.28.0  -> 5 known vuln(s)" in out
