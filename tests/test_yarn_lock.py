"""Unit tests for GuardX's yarn.lock support in `audit_dependencies`.

`mcp` and `httpx` are not installed in this environment, so both modules
are stubbed in `sys.modules` before importing `server.py`, following the
same pattern as `tests/test_lockfiles.py`.  OSV queries are faked — no
network is used.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import types
from pathlib import Path


# ---------------------------------------------------------------------------
# Module stubs (copied from tests/test_lockfiles.py)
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
    "guardx_server_yarn_lock", REPO_ROOT / "server.py"
)
assert _spec and _spec.loader
guardx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guardx)


def run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, payload=None):
        self.status_code = 200
        self._payload = payload if payload is not None else {"vulns": []}
        self.headers = {}

    def json(self):
        return self._payload


class FakeClient:
    def __init__(self, *args, **kwargs):
        self.posts = []

    async def post(self, url: str, json: dict):
        self.posts.append((url, json))
        if "queries" in json:
            return FakeResponse(payload={"results": [
                {"vulns": []} for _ in json["queries"]]})
        return FakeResponse()


def _audit(tmp_path, filename: str, text: str):
    class PatchedClient:
        client = None

        def __init__(self, *args, **kwargs):
            PatchedClient.client = FakeClient()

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
        out = run(guardx.audit_dependencies(str(manifest)))
    finally:
        httpx_stub.AsyncClient = orig
    return out, PatchedClient.client


# ---------------------------------------------------------------------------
# Sample fixtures
# ---------------------------------------------------------------------------

V1_YARN_LOCK = """\
# yarn lockfile v1

"lodash@^4.17.20", lodash@~4.17.0:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"
  integrity sha512-abc123

"@babel/core@^7.0.0":
  version "7.21.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.21.0.tgz#def"
  integrity sha512-def456
"""

BERRY_V6_YARN_LOCK = """\
__metadata:
  version: 6
  cacheKey: 8

"lodash@npm:^4.17.20":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: 8a7c8c8d
  languageName: node
  linkType: hard

"@babel/core@npm:^7.0.0":
  version: 7.21.0
  resolution: "@babel/core@npm:7.21.0"
  checksum: abcdef01
  languageName: node
  linkType: hard
"""

BERRY_V8_YARN_LOCK = """\
__metadata:
  version: 8
  cacheKey: 10

"express@npm:^4.18.0":
  version: 4.18.2
  resolution: "express@npm:4.18.2"
  checksum: 11223344
  languageName: node
  linkType: hard
"""

SKIP_ENTRIES_YARN_LOCK = """\
# yarn lockfile v1

"lodash@^4.17.21":
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"

"my-app@workspace:.":
  version "0.0.0"

"patched-pkg@patch:lodash@^4.17.21#./patches/lodash.patch":
  version "4.17.21"
"""

DUPLICATE_YARN_LOCK = """\
# yarn lockfile v1

"lodash@^4.17.20":
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"

"lodash@~4.17.0":
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz#abc"
"""


# ---------------------------------------------------------------------------
# Parser unit tests
# ---------------------------------------------------------------------------

# Test 1 — v1: two descriptors share a version; scoped name; unquoted header
def test_v1_multi_descriptor_and_scoped_name():
    pairs = dict(guardx._parse_yarn_lock(V1_YARN_LOCK))
    # Both descriptors in the first entry resolve to the same version.
    assert pairs["lodash"] == "4.17.21"
    # Scoped package parses to its full scoped name.
    assert pairs["@babel/core"] == "7.21.0"


# Test 2 — v1: entry with no version line is skipped; garbage lines ignored
def test_v1_no_version_line_skipped():
    text = """\
# yarn lockfile v1

"some-pkg@^1.0.0":
  resolved "https://example.com/pkg.tgz"
  integrity sha512-nope

"good-pkg@^2.0.0":
  version "2.0.0"
  resolved "https://example.com/good.tgz"

this is garbage @@@ not a valid line at all
"""
    pairs = dict(guardx._parse_yarn_lock(text))
    assert "some-pkg" not in pairs
    assert pairs["good-pkg"] == "2.0.0"


# Test 3 — Berry v6: npm: protocol stripped, unquoted version line parsed
def test_berry_v6_parsed():
    pairs = dict(guardx._parse_yarn_lock(BERRY_V6_YARN_LOCK))
    assert pairs["lodash"] == "4.17.21"
    assert pairs["@babel/core"] == "7.21.0"
    # __metadata must not appear as a package
    assert "__metadata" not in pairs


# Test 4 — Berry v8: metadata version: 8 does not interfere
def test_berry_v8_parsed():
    pairs = dict(guardx._parse_yarn_lock(BERRY_V8_YARN_LOCK))
    assert pairs["express"] == "4.18.2"
    assert len(pairs) == 1


# Test 5 — workspace: and patch: entries are skipped entirely
def test_workspace_and_patch_entries_skipped():
    pairs = dict(guardx._parse_yarn_lock(SKIP_ENTRIES_YARN_LOCK))
    # lodash from the plain npm entry should be present
    assert pairs.get("lodash") == "4.17.21"
    # workspace entry must be absent
    assert "my-app" not in pairs
    # patch entry must be absent (the name parsed from the patch descriptor
    # is skipped because the protocol is not npm)
    # The only key should be lodash.
    assert set(pairs.keys()) == {"lodash"}


# Test 6 — duplicate (name, version) across two entries is yielded once
def test_duplicate_pair_yielded_once():
    pairs = list(guardx._parse_yarn_lock(DUPLICATE_YARN_LOCK))
    assert pairs.count(("lodash", "4.17.21")) == 1


# Test 7 — empty string and nonsense text yield nothing, no exception
def test_empty_and_garbage_yield_nothing():
    assert list(guardx._parse_yarn_lock("")) == []
    assert list(guardx._parse_yarn_lock("   \n\n   ")) == []
    assert list(guardx._parse_yarn_lock("not a lockfile at all\n!@#$%^&*")) == []


# Test 7b — Berry @npm: aliases resolve to the real package (plain + scoped)
def test_berry_npm_alias_resolves_to_real_package():
    text = """\
__metadata:
  version: 6
  cacheKey: 8

"my-lodash@npm:lodash@^4.17.20":
  version: 4.17.21
  resolution: "my-lodash@npm:4.17.21"
  checksum: aaa
  languageName: node
  linkType: hard

"@myorg/alias@npm:@babel/core@^7.0.0":
  version: 7.21.0
  resolution: "@myorg/alias@npm:7.21.0"
  checksum: bbb
  languageName: node
  linkType: hard

"lodash@npm:^4.17.20":
  version: 4.17.21
  resolution: "lodash@npm:4.17.21"
  checksum: ccc
  languageName: node
  linkType: hard
"""
    pairs = dict(guardx._parse_yarn_lock(text))
    # Aliases resolve to the real package; the alias name never appears.
    assert pairs["lodash"] == "4.17.21"
    assert pairs["@babel/core"] == "7.21.0"
    assert "my-lodash" not in pairs
    assert "@myorg/alias" not in pairs
    assert not any("alias" in n for n in pairs)


# Test 7c — non-registry URL entries skipped (https:/git+), incl. scoped patch
def test_non_registry_url_entries_skipped():
    text = """\
# yarn lockfile v1

"http-pkg@https://example.com/pkg.tgz":
  version "1.0.0"

"git-pkg@git+https://github.com/org/repo.git#abc":
  version "1.0.0"

"@scope/pkg@patch:@scope/orig@1.0.0#./p.patch":
  version "1.0.0"

"normal-pkg@^1.0.0":
  version "1.0.0"
"""
    pairs = dict(guardx._parse_yarn_lock(text))
    assert pairs == {"normal-pkg": "1.0.0"}


# Test 7d — a range containing a comma stays one descriptor
def test_comma_inside_quoted_range_not_split():
    text = """\
# yarn lockfile v1

"pkg@>=1.0.0, <2.0.0", "other@^1.0.0":
  version "1.5.0"
"""
    pairs = dict(guardx._parse_yarn_lock(text))
    assert pairs == {"pkg": "1.5.0", "other": "1.5.0"}


# ---------------------------------------------------------------------------
# Audit-level integration test (fake OSV, no network)
# ---------------------------------------------------------------------------

# Test 8 — audit_dependencies dispatches yarn.lock to npm, queries OSV
def test_audit_yarn_lock_queries_npm(tmp_path):
    # A simple v1 yarn.lock with two packages including a scoped one.
    text = """\
# yarn lockfile v1

"express@^4.18.0":
  version "4.18.2"
  resolved "https://registry.yarnpkg.com/express/-/express-4.18.2.tgz#abc"
  integrity sha512-abc

"@babel/core@^7.0.0":
  version "7.21.0"
  resolved "https://registry.yarnpkg.com/@babel/core/-/core-7.21.0.tgz#def"
  integrity sha512-def
"""
    out, client = _audit(tmp_path, "yarn.lock", text)

    # Report header should name npm as the ecosystem.
    assert "Ecosystem: npm" in out
    # Both packages should be counted.
    assert "Dependencies checked: 2" in out

    # Collect all query dicts sent to the fake OSV client.
    all_queries = [q for _, p in client.posts for q in p.get("queries", [])]

    queried_names = {q["package"]["name"] for q in all_queries}
    assert "express" in queried_names
    assert "@babel/core" in queried_names

    # Every query must use the npm ecosystem.
    assert all(q["package"]["ecosystem"] == "npm" for q in all_queries)

    # Versions must match what was in the lockfile.
    by_name = {q["package"]["name"]: q["version"] for q in all_queries}
    assert by_name["express"] == "4.18.2"
    assert by_name["@babel/core"] == "7.21.0"
