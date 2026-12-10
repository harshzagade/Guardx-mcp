"""Unit tests for GuardX's pnpm-lock.yaml support in ``audit_dependencies``.

``mcp`` and ``httpx`` are not installed in this environment (and we do not
install packages to run tests), so this suite stubs both modules in
``sys.modules`` before importing ``server.py``, following the same pattern
as ``tests/test_lockfiles.py``.  OSV queries are faked — no network is used.
"""

from __future__ import annotations

import asyncio
import importlib.util
import sys
import types
from pathlib import Path


# ---------------------------------------------------------------------------
# Module stubs (identical block to tests/test_lockfiles.py)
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
    "guardx_server_pnpm_lock", REPO_ROOT / "server.py"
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
            return FakeResponse(
                payload={"results": [{"vulns": []} for _ in json["queries"]]}
            )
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
# Sample lockfile fixtures
# ---------------------------------------------------------------------------

PNPM_LOCK_V6 = """\
lockfileVersion: '6.0'

settings:
  autoInstallPeers: true
  excludeLinksFromLockfile: false

importers:

  .:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2
    devDependencies:
      jest:
        specifier: ^29.7.0
        version: 29.7.0

packages:

  /express@4.18.2:
    resolution: {integrity: sha512-abc}
    engines: {node: '>= 0.10.0'}
    dependencies:
      accepts: 1.3.8
    dev: false

  /@babel/core@7.21.0:
    resolution: {integrity: sha512-def}
    dev: false

  /react-dom@18.2.0(react@18.2.0):
    resolution: {integrity: sha512-ghi}
    peerDependencies:
      react: ^18.2.0
    dev: false
"""

PNPM_LOCK_V9 = """\
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      lodash:
        specifier: ^4.17.21
        version: 4.17.21

packages:

  /lodash@4.17.21:
    resolution: {integrity: sha512-xxx}

  /semver@7.5.4:
    resolution: {integrity: sha512-yyy}

snapshots:

  /lodash@4.17.21:
    dependencies:
      accepts: 1.3.8

  /semver@7.5.4:
    dependencies:
      lru-cache: 10.2.0
"""

PNPM_LOCK_IMPORTERS_ONLY = """\
lockfileVersion: '6.0'

importers:

  .:
    dependencies:
      chalk:
        specifier: ^5.0.0
        version: 5.3.0
    devDependencies:
      typescript:
        specifier: ^5.0.0
        version: 5.1.6
    optionalDependencies:
      fsevents:
        specifier: ^2.3.0
        version: 2.3.3
"""

PNPM_LOCK_SKIP_ENTRIES = """\
lockfileVersion: '6.0'

importers:

  .:
    dependencies:
      local-pkg:
        specifier: file:../local
        version: file:../local
      linked-pkg:
        specifier: link:../linked
        version: link:../linked
      normal-pkg:
        specifier: ^1.0.0
        version: 1.0.0

packages:

  /file-pkg@file:../somewhere:
    dev: false

  /link-pkg@link:../other:
    dev: false

  /git-pkg@git+https://github.com/org/repo.git#abc:
    dev: false

  /normal-pkg@1.0.0:
    dev: false
"""

PNPM_LOCK_ALIAS = """\
lockfileVersion: '6.0'

packages:

  /alias@npm:real@1.0.0:
    resolution: {integrity: sha512-aaa}
    dev: false
"""

PNPM_LOCK_CROSS_SECTION_DUPE = """\
lockfileVersion: '6.0'

importers:

  .:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2

packages:

  /express@4.18.2:
    resolution: {integrity: sha512-abc}
    dev: false
"""


# ---------------------------------------------------------------------------
# Parser unit tests
# ---------------------------------------------------------------------------


def test_v6_packages_plain_and_scoped():
    """packages: section yields plain names and scoped @scope/name packages."""
    pairs = list(guardx._parse_pnpm_lock(PNPM_LOCK_V6))
    names = [n for n, _ in pairs]
    # From packages: section
    assert "express" in names
    assert "@babel/core" in names
    assert "react-dom" in names
    # From importers: section (already in packages:, deduped to once each)
    assert names.count("express") == 1
    assert names.count("jest") == 1  # jest only in importers


def test_v6_peer_suffix_stripped():
    """react-dom@18.2.0(react@18.2.0) yields ('react-dom', '18.2.0')."""
    pairs = list(guardx._parse_pnpm_lock(PNPM_LOCK_V6))
    assert ("react-dom", "18.2.0") in pairs


def test_v9_snapshots_not_double_counted():
    """v9 snapshots: section is ignored; each package appears exactly once."""
    pairs = list(guardx._parse_pnpm_lock(PNPM_LOCK_V9))
    names_vers = [(n, v) for n, v in pairs]
    # lodash appears in importers: + packages: + snapshots:; expect once
    assert names_vers.count(("lodash", "4.17.21")) == 1
    assert names_vers.count(("semver", "7.5.4")) == 1


def test_importers_direct_deps_parsed():
    """importers: yields name+version from version: lines; specifier: never leaks."""
    pairs = list(guardx._parse_pnpm_lock(PNPM_LOCK_V6))
    versions = {n: v for n, v in pairs}
    # express resolved version from importers (also in packages:, same value)
    assert versions.get("express") == "4.18.2"
    # jest only in importers devDependencies
    assert versions.get("jest") == "29.7.0"
    # specifier values must not appear as versions
    all_versions = {v for _, v in pairs}
    assert "^4.18.0" not in all_versions
    assert "^29.7.0" not in all_versions


def test_importers_only_lockfile():
    """A lockfile with no packages: section still yields direct deps from importers:."""
    pairs = list(guardx._parse_pnpm_lock(PNPM_LOCK_IMPORTERS_ONLY))
    d = dict(pairs)
    assert d.get("chalk") == "5.3.0"
    assert d.get("typescript") == "5.1.6"
    assert d.get("fsevents") == "2.3.3"


def test_file_and_link_entries_skipped():
    """file: and link: entries are skipped in both packages: and importers: sections."""
    pairs = list(guardx._parse_pnpm_lock(PNPM_LOCK_SKIP_ENTRIES))
    names = {n for n, _ in pairs}
    assert "file-pkg" not in names
    assert "link-pkg" not in names
    assert "git-pkg" not in names
    assert "local-pkg" not in names
    assert "linked-pkg" not in names
    # only the normal registry entry survives
    assert "normal-pkg" in names


def test_cross_section_deduplication():
    """(name, version) appearing in both importers: and packages: is yielded once."""
    pairs = list(guardx._parse_pnpm_lock(PNPM_LOCK_CROSS_SECTION_DUPE))
    assert pairs.count(("express", "4.18.2")) == 1


def test_empty_and_nonsense_input():
    """Empty string and nonsense text yield nothing and do not raise."""
    assert list(guardx._parse_pnpm_lock("")) == []
    assert list(guardx._parse_pnpm_lock("   \n\n  ")) == []
    assert list(guardx._parse_pnpm_lock("not yaml at all\nrandom: text\n!!!")) == []


def test_aliased_npm_key():
    """An aliased key /alias@npm:real@1.0.0 yields ('real', '1.0.0')."""
    pairs = list(guardx._parse_pnpm_lock(PNPM_LOCK_ALIAS))
    assert ("real", "1.0.0") in pairs
    # the alias name must not appear
    names = [n for n, _ in pairs]
    assert "alias" not in names


def test_unslashed_and_quoted_packages_keys():
    """packages: keys without a leading '/' and quoted keys still parse."""
    text = """\
lockfileVersion: '9.0'

packages:

  lodash@4.17.21:
    resolution: {integrity: sha512-xxx}

  '@babel/core@7.21.0':
    resolution: {integrity: sha512-yyy}
"""
    pairs = dict(guardx._parse_pnpm_lock(text))
    assert pairs["lodash"] == "4.17.21"
    assert pairs["@babel/core"] == "7.21.0"


def test_importers_aliased_version_resolves_to_real_package():
    """An aliased dep whose version: reads 'real-pkg@1.2.3' yields the real package."""
    text = """\
lockfileVersion: '6.0'

importers:

  .:
    dependencies:
      alias-pkg:
        specifier: npm:real-pkg@^1.2.0
        version: real-pkg@1.2.3
"""
    pairs = list(guardx._parse_pnpm_lock(text))
    assert ("real-pkg", "1.2.3") in pairs
    assert not any(n == "alias-pkg" for n, _ in pairs)


def test_importers_peer_suffix_stripped():
    """A peer suffix on an importers: version: line is stripped."""
    text = """\
lockfileVersion: '9.0'

importers:

  .:
    dependencies:
      react-dom:
        specifier: ^18.2.0
        version: 18.2.0(react@18.2.0)
"""
    pairs = list(guardx._parse_pnpm_lock(text))
    assert ("react-dom", "18.2.0") in pairs


def test_importers_url_version_skipped():
    """A URL version: in importers: is skipped, never queried."""
    text = """\
lockfileVersion: '6.0'

importers:

  .:
    dependencies:
      remote-pkg:
        specifier: https://example.com/pkg.tgz
        version: https://example.com/pkg.tgz
      normal-pkg:
        specifier: ^1.0.0
        version: 1.0.0
"""
    pairs = dict(guardx._parse_pnpm_lock(text))
    assert pairs == {"normal-pkg": "1.0.0"}


# ---------------------------------------------------------------------------
# Audit-level test (fake OSV — no network)
# ---------------------------------------------------------------------------


def test_pnpm_lock_audit_queries_npm(tmp_path):
    """audit_dependencies dispatches pnpm-lock.yaml to the npm ecosystem."""
    lockfile_text = """\
lockfileVersion: '6.0'

importers:

  .:
    dependencies:
      express:
        specifier: ^4.18.0
        version: 4.18.2

packages:

  /express@4.18.2:
    resolution: {integrity: sha512-abc}
    dev: false

  /@scope/pkg@2.0.1:
    resolution: {integrity: sha512-def}
    dev: false
"""
    out, client = _audit(tmp_path, "pnpm-lock.yaml", lockfile_text)

    # Report header should name the npm ecosystem
    assert "Ecosystem: npm" in out

    # All OSV queries must target the npm ecosystem
    all_queries = [
        q
        for _, payload in client.posts
        for q in payload.get("queries", [])
    ]
    assert all_queries, "expected at least one OSV query"
    assert all(
        q["package"]["ecosystem"] == "npm" for q in all_queries
    ), "non-npm ecosystem query found"

    # Both packages must have been queried
    queried_names = {q["package"]["name"] for q in all_queries}
    assert "express" in queried_names
    assert "@scope/pkg" in queried_names

    # Versions must match
    by_name = {q["package"]["name"]: q["version"] for q in all_queries}
    assert by_name["express"] == "4.18.2"
    assert by_name["@scope/pkg"] == "2.0.1"

    # Dependencies checked count
    assert "Dependencies checked: 2" in out
