"""Unit tests for GuardX's `check_pwned_passwords_file` tool.

`mcp` and `httpx` are not installed in this environment (and we do not
install packages to run tests), so this suite stubs both modules in
`sys.modules` before importing `server.py`. The stub `FastMCP.tool()`
returns the decorated function unchanged, exactly like FastMCP 1.x does,
so these tests exercise the real tool logic: file reading, blank-line
skipping, and the batch report — passwords never appear in output.
"""

from __future__ import annotations

import asyncio
import hashlib
import importlib.util
import sys
import types
from pathlib import Path


# ---------------------------------------------------------------------------
# Module stubs
# ---------------------------------------------------------------------------

# Installed exactly once per pytest process (this file may share the process
# with other GuardX test modules): stub objects must be shared, otherwise a
# monkeypatch in one module misses the objects bound by another.
_STUB_SENTINEL = "__guardx_test_stubs_installed__"


def _install_stubs() -> None:
    if getattr(sys, _STUB_SENTINEL, False):
        return
    # --- httpx stub --------------------------------------------------------
    httpx = types.ModuleType("httpx")

    class RequestError(Exception):
        pass

    class AsyncClient:  # pragma: no cover - replaced by monkeypatching
        def __init__(self, *args, **kwargs):
            raise AssertionError("test must patch httpx.AsyncClient")

    httpx.RequestError = RequestError
    httpx.AsyncClient = AsyncClient
    sys.modules["httpx"] = httpx

    # --- mcp stub ----------------------------------------------------------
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
_spec = importlib.util.spec_from_file_location("guardx_server", REPO_ROOT / "server.py")
assert _spec and _spec.loader
guardx = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(guardx)


# ---------------------------------------------------------------------------
# Fake HIBP transport
# ---------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, status_code: int = 200, text: str = ""):
        self.status_code = status_code
        self.text = text


class FakeClient:
    """Drop-in for httpx.AsyncClient used as `async with` + `.get()`."""

    seen = []  # class-level log of constructed clients

    def __init__(self, *args, **kwargs):
        self.kwargs = kwargs
        self.requests = []
        FakeClient.seen.append(self)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url: str) -> FakeResponse:
        self.requests.append(url)
        return self.handler(url)

    # tests set this per-case
    handler = staticmethod(lambda url: FakeResponse())


def patch_client(monkeypatch, handler):
    FakeClient.seen.clear()
    FakeClient.handler = staticmethod(handler)
    monkeypatch.setattr(sys.modules["httpx"], "AsyncClient", FakeClient)


def run(coro):
    return asyncio.run(coro)


def sha1_upper(password: str) -> str:
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_breached_and_clean_mix_skips_blanks(tmp_path, monkeypatch):
    pw_breached = "SecretBreachedPass!1"
    pw_clean = "SuperUniqueCleanPass!9"
    suffix_breached = sha1_upper(pw_breached)[5:]
    prefix_clean = sha1_upper(pw_clean)[:5]

    def handler(url):
        if url.endswith(sha1_upper(pw_breached)[:5]):
            return FakeResponse(text=f"{suffix_breached}:42\n")
        if url.endswith(prefix_clean):
            return FakeResponse(text="")
        return FakeResponse(text="")

    patch_client(monkeypatch, handler)
    pw_file = tmp_path / "passwords.txt"
    pw_file.write_text(
        f"\n   \n{pw_breached}\n\n{pw_clean}\n  \t  \n", encoding="utf-8"
    )
    out = run(guardx.check_pwned_passwords_file(str(pw_file)))

    lines = out.splitlines()
    assert lines[0] == (
        "Password breach check: 2 checked (1 breached, 1 clean, 0 errors)"
    )
    assert lines[1].startswith("Password 1: WARNING")
    assert "42 times" in lines[1]
    assert lines[2].startswith("Password 2: NOT found")
    assert pw_breached not in out  # passwords never appear in output
    assert pw_clean not in out


def test_shared_prefix_costs_single_range_request(tmp_path, monkeypatch):
    # Two distinct passwords sharing a 5-char SHA-1 prefix: the batch
    # groups by prefix, so one range request serves both.
    guardx._HIBP_PREFIX_CACHE.clear()
    # Two distinct passwords sharing a 5-hex-char (20-bit) SHA-1 prefix:
    # the first candidate defines the target prefix, then scan for a
    # second collision — expected ~1M candidates, ~1s of hashing.
    base = b"prefix-probe-"
    first = base + b"0"
    target_prefix = hashlib.sha1(first).hexdigest()[:5].upper()
    matching = [first.decode()]
    for i in range(1, 5_000_000):
        cand = base + str(i).encode()
        if hashlib.sha1(cand).hexdigest()[:5].upper() == target_prefix:
            matching.append(cand.decode())
            break
    assert len(matching) == 2, "expected two passwords sharing a prefix"

    patch_client(monkeypatch, lambda url: FakeResponse(text=""))
    pw_file = tmp_path / "shared_prefix.txt"
    pw_file.write_text("\n".join(matching) + "\n", encoding="utf-8")
    out = run(guardx.check_pwned_passwords_file(str(pw_file)))

    assert len(FakeClient.seen) == 1
    assert len(FakeClient.seen[0].requests) == 1
    assert FakeClient.seen[0].requests[0].endswith(target_prefix)
    assert out.startswith(
        "Password breach check: 2 checked (0 breached, 2 clean, 0 errors)"
    )


def test_missing_file_returns_error_with_path(tmp_path):
    missing = tmp_path / "does_not_exist.txt"
    out = run(guardx.check_pwned_passwords_file(str(missing)))
    assert out.startswith("Error:")
    assert str(missing) in out


def test_directory_path_returns_error(tmp_path):
    out = run(guardx.check_pwned_passwords_file(str(tmp_path)))
    assert out.startswith("Error:")
    assert "directory" in out


def test_empty_file_or_only_blanks_returns_error(tmp_path):
    empty_file = tmp_path / "blanks_only.txt"
    empty_file.write_text("\n   \n\t\n", encoding="utf-8")
    out = run(guardx.check_pwned_passwords_file(str(empty_file)))
    assert out.startswith("Error:")
    assert "no passwords" in out.lower()


def test_empty_path_returns_error():
    out = run(guardx.check_pwned_passwords_file(""))
    assert out.startswith("Error:")
