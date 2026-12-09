"""Unit tests for the JSON output mode of `audit_dependencies`.

With `json_output=True` the report is emitted as machine-readable JSON
(tool, path, ecosystems, counts, findings with id/aliases/CVSS score/
fixed-version guidance, plus the severity-filter metadata and the
per-package worst-severity rollup when they apply) for CI pipelines
and other consumers, mirroring the `scan_secrets` JSON mode. `mcp` and
`httpx` are stubbed exactly like the other suites — no packages are
installed to run these tests.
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
    "guardx_server_json_deps", REPO_ROOT / "server.py"
)
assert _spec and _spec.loader
guardx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guardx)


# ---------------------------------------------------------------------------
# Fakes (same shape as tests/test_sarif_dependencies.py)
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

    def __init__(self, vulns_by_name=None, status_code: int = 200):
        self.vulns_by_name = vulns_by_name or {}
        self.status_code = status_code
        self.posts = []

    async def post(self, url: str, json: dict):
        self.posts.append((url, json))
        if self.status_code != 200:
            return FakeResponse(self.status_code, {})
        if "queries" in json:
            # querybatch: one result per query, in query order.
            return FakeResponse(payload={"results": [
                {"vulns": self.vulns_by_name.get(q["package"]["name"], [])}
                for q in json["queries"]]})
        name = json["package"]["name"]
        return FakeResponse(payload={"vulns": self.vulns_by_name.get(name, [])})


def run(coro):
    return asyncio.run(coro)


def _audit(tmp_path, vulns_by_name, text="requests==2.28.0\n",
           filename="requirements.txt", status_code=200, **kwargs):
    """Run audit_dependencies against a fake OSV client; return the report."""
    class PatchedClient:
        client = None

        def __init__(self, *args, **kwargs):
            PatchedClient.client = FakeClient(
                vulns_by_name, status_code=status_code)

        async def __aenter__(self):
            return PatchedClient.client

        async def __aexit__(self, *exc):
            return False

    httpx_stub = sys.modules["httpx"]
    orig = httpx_stub.AsyncClient
    httpx_stub.AsyncClient = PatchedClient
    try:
        manifest = tmp_path / filename
        manifest.write_text(text)
        return run(guardx.audit_dependencies(
            str(manifest), json_output=True, **kwargs))
    finally:
        httpx_stub.AsyncClient = orig


def _json(tmp_path, vulns_by_name, **kwargs):
    return json.loads(_audit(tmp_path, vulns_by_name, **kwargs))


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
# JSON shape
# ---------------------------------------------------------------------------

def test_json_shape_mixed_two_vulns_and_unscored(tmp_path):
    vulns_by_name = {
        "requests": [
            _vuln(
                "GHSA-xxxx",
                score=7.5,
                summary="High severity issue in requests",
                aliases=["CVE-2026-0001"],
                affected=_affected_fixed("requests", "PyPI",
                                        introduced="0", fixed="2.28.1"),
            )
        ],
        "urllib3": [
            # No `affected` data: no fixed-version guidance, score None.
            _vuln(
                "GHSA-yyyy",
                summary="Unscored issue in urllib3",
                aliases=["CVE-2026-0002"],
            )
        ],
    }
    data = _json(
        tmp_path, vulns_by_name,
        text="requests==2.28.0\nurllib3==1.26.0\n",
    )

    assert data["tool"] == "audit_dependencies"
    assert data["path"] == str(tmp_path / "requirements.txt")
    assert data["ecosystems"] == ["PyPI"]
    assert data["dependencies_checked"] == 2
    assert data["vulnerable_packages"] == 2
    assert data["cache_hits"] == 0
    assert data["lookups_failed"] == 0
    assert "min_severity" not in data
    assert "filtered_out" not in data
    assert len(data["findings"]) == 2

    f0 = data["findings"][0]
    assert list(f0.keys()) == [
        "name", "version", "ecosystem", "id", "label", "score",
        "summary", "aliases", "guidance", "fixed",
    ]
    assert f0["name"] == "requests"
    assert f0["version"] == "2.28.0"
    assert f0["ecosystem"] == "PyPI"
    assert f0["id"] == "GHSA-xxxx"
    assert f0["label"] == "HIGH"
    assert f0["score"] == 7.5
    assert f0["aliases"] == ["CVE-2026-0001"]
    assert f0["guidance"] == "upgrade to >= 2.28.1"
    assert f0["fixed"] == "2.28.1"

    f1 = data["findings"][1]
    assert f1["id"] == "GHSA-yyyy"
    assert f1["label"] == "UNKNOWN"
    assert f1["score"] is None
    assert f1["fixed"] is None
    assert f1["guidance"] == ""


def test_clean_scan_omits_worst_severity_by_package(tmp_path):
    data = _json(tmp_path, {"requests": []})

    assert data["findings"] == []
    assert data["vulnerable_packages"] == 0
    assert "worst_severity_by_package" not in data


def test_worst_severity_by_package_present_and_worst_first(tmp_path):
    vulns_by_name = {
        "pkg-low": [
            _vuln("GHSA-low1", score=2.0,
                  affected=_affected_fixed("pkg-low", "PyPI",
                                          introduced="0", fixed="1.0.1"))
        ],
        "pkg-crit": [
            _vuln("GHSA-crit1", score=9.8,
                  affected=_affected_fixed("pkg-crit", "PyPI",
                                          introduced="0", fixed="2.0.0"))
        ],
    }
    data = _json(
        tmp_path, vulns_by_name,
        text="pkg-low==1.0.0\npkg-crit==1.9.0\n",
    )

    assert "worst_severity_by_package" in data
    worst_map = data["worst_severity_by_package"]
    assert list(worst_map.keys())[0] == "pkg-crit==1.9.0"
    assert worst_map["pkg-crit==1.9.0"] == {"label": "CRITICAL", "score": 9.8}
    assert worst_map["pkg-low==1.0.0"] == {"label": "LOW", "score": 2.0}


def test_min_severity_filters_medium_and_sets_filtered_out(tmp_path):
    vulns_by_name = {
        "pkg-med": [
            _vuln("GHSA-med1", score=5.0,
                  affected=_affected_fixed("pkg-med", "PyPI",
                                          introduced="0", fixed="1.1.0"))
        ],
        "pkg-high": [
            _vuln("GHSA-high1", score=8.0,
                  affected=_affected_fixed("pkg-high", "PyPI",
                                          introduced="0", fixed="1.1.0"))
        ],
    }
    data = _json(
        tmp_path, vulns_by_name,
        text="pkg-med==1.0.0\npkg-high==1.0.0\n",
        min_severity="HIGH",
    )

    assert data["min_severity"] == "HIGH"
    assert data["filtered_out"] == 1
    assert len(data["findings"]) == 1
    assert data["findings"][0]["id"] == "GHSA-high1"


def test_cache_hits_counted_for_duplicate_package(tmp_path):
    data = _json(
        tmp_path, {"requests": []},
        text="requests==2.28.0\nrequests==2.28.0\n",
    )

    assert data["cache_hits"] >= 1


def test_lookups_failed_counted_on_500_status(tmp_path):
    data = _json(
        tmp_path, {"requests": []},
        text="requests==2.28.0\n",
        status_code=500,
    )

    assert data["lookups_failed"] == 1


def test_json_and_sarif_conflict_returns_error_object(tmp_path):
    manifest = tmp_path / "requirements.txt"
    manifest.write_text("requests==2.28.0\n")

    raw = run(guardx.audit_dependencies(
        str(manifest), sarif_output=True, json_output=True))
    data = json.loads(raw)
    assert data == {
        "tool": "audit_dependencies",
        "path": str(manifest),
        "error": "json_output and sarif_output cannot be combined: "
                 "pick one report format",
    }


def test_error_paths_in_json_mode(tmp_path):
    missing_path = str(tmp_path / "does_not_exist.txt")
    missing_data = json.loads(
        run(guardx.audit_dependencies(missing_path, json_output=True)))
    assert missing_data["tool"] == "audit_dependencies"
    assert isinstance(missing_data["error"], str)
    assert not missing_data["error"].startswith("Error: ")

    unsupported_data = _json(
        tmp_path, {}, text="foo\n", filename="unknown.manifest")
    assert unsupported_data["tool"] == "audit_dependencies"
    assert isinstance(unsupported_data["error"], str)
    assert not unsupported_data["error"].startswith("Error: ")

    unpinned_data = _json(
        tmp_path, {}, text="requests\n", filename="requirements.txt")
    assert unpinned_data["tool"] == "audit_dependencies"
    assert isinstance(unpinned_data["error"], str)
    assert not unpinned_data["error"].startswith("Error: ")
