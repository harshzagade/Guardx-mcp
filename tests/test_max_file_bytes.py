"""Unit tests for the `max_file_bytes` override in `scan_secrets`.

A `.guardx.toml` at the scan root (or an explicit `max_file_bytes=`
argument) raises or lowers the large-file skip bar from the 1 MB
default, so a repo with legitimately large vendored files can keep
coverage instead of losing it silently. Explicit arguments always win
over the config; invalid values are errors.

`mcp` and `httpx` are not installed in this environment (and we do not
install packages to run tests), so this suite stubs both modules in
`sys.modules` before importing `server.py`. The stub `FastMCP.tool()`
returns the decorated function unchanged, exactly like FastMCP 1.x does,
so these tests exercise the real tool logic. Scans run against `tmp_path`
fixtures — no real target is ever touched.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import types
from pathlib import Path


# ---------------------------------------------------------------------------
# Module stubs
# ---------------------------------------------------------------------------

# Stub objects are shared across the whole suite and installed exactly once
# per pytest process (see the sentinel below): a monkeypatch in one module
# must hit the same objects `server.py` bound in every module.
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

# Load under a module name unique to this file so re-executing server.py
# cannot clobber another test module's copy in sys.modules.
_SPEC = importlib.util.spec_from_file_location(
    "guardx_server_max_file_bytes",
    str(Path(__file__).resolve().parent.parent / "server.py"),
)
server = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(server)


def _write(tmp_path, name, content):
    fp = tmp_path / name
    fp.parent.mkdir(parents=True, exist_ok=True)
    fp.write_text(content)
    return str(fp)


FAKE_KEY = "AKIA" + "A" * 16  # format-valid, not a real credential


def _write_sized_file_with_secret(tmp_path, name, total_bytes):
    """Write a file of ~total_bytes whose last line holds a fake secret.

    Padding is many short `#` lines (not one giant line) so the secret
    stays its own line; no multi-megabyte literals are needed.
    """
    secret = f'AWS_ACCESS_KEY_ID = "{FAKE_KEY}"\n'.encode("utf-8")
    pad_line = b"#" * 1000 + b"\n"
    target = tmp_path / name
    with target.open("wb") as fh:
        remaining = total_bytes - len(secret)
        while remaining >= len(pad_line):
            fh.write(pad_line)
            remaining -= len(pad_line)
        if remaining > 0:
            fh.write(b"#" * (remaining - 1) + b"\n")
        fh.write(secret)
    return str(target)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_default_skips_over_1mb_and_renders_exact_1mb_header(tmp_path):
    _write_sized_file_with_secret(tmp_path, "large_config.env", 1_100_000)
    report = server.scan_secrets(str(tmp_path))
    assert "Skipped (over 1 MB): 1" in report
    assert "Findings: 0" in report
    assert FAKE_KEY not in report  # skipped file's secret never surfaces


def test_config_raises_limit_and_scans_file_over_1mb(tmp_path):
    _write(tmp_path, ".guardx.toml",
           "[scan_secrets]\nmax_file_bytes = 2000000\n")
    _write_sized_file_with_secret(tmp_path, "medium_bundle.js", 1_500_000)
    report = json.loads(server.scan_secrets(str(tmp_path),
                                            json_output=True))
    assert report["config"]["max_file_bytes"] == 2000000
    assert report["findings_count"] == 1
    assert report["skipped_large_files"] == 0


def test_explicit_arg_overrides_config_and_formats_header(tmp_path):
    _write(tmp_path, ".guardx.toml",
           "[scan_secrets]\nmax_file_bytes = 2000000\n")
    _write_sized_file_with_secret(tmp_path, "oversized.txt", 1_200_000)
    report = server.scan_secrets(str(tmp_path), max_file_bytes=500_000)
    assert "Skipped (over 0.5 MB): 1" in report
    assert "Findings: 0" in report


def test_explicit_arg_raises_limit_over_config(tmp_path):
    _write(tmp_path, ".guardx.toml",
           "[scan_secrets]\nmax_file_bytes = 500000\n")
    _write_sized_file_with_secret(tmp_path, "medium_bundle.js", 1_500_000)
    report = json.loads(server.scan_secrets(
        str(tmp_path), max_file_bytes=2_000_000, json_output=True))
    assert report["config"]["max_file_bytes"] == 2000000
    assert report["findings_count"] == 1


def test_config_max_file_bytes_invalid_is_error(tmp_path):
    _write(tmp_path, "app.py", "x = 1\n")
    for bad in ("0", "-100", '"1000000"', "true"):
        _write(tmp_path, ".guardx.toml",
               f"[scan_secrets]\nmax_file_bytes = {bad}\n")
        report = server.scan_secrets(str(tmp_path))
        assert report.startswith(
            "Error: invalid config .guardx.toml: "
            "max_file_bytes must be a positive integer"
        ), bad


def test_explicit_max_file_bytes_invalid_is_error(tmp_path):
    _write(tmp_path, "app.py", "x = 1\n")
    for bad in (0, -1, "2000000", True):
        report = server.scan_secrets(str(tmp_path), max_file_bytes=bad)
        assert report.startswith(
            "Error: max_file_bytes must be a positive integer"
        ), bad
        parsed = json.loads(server.scan_secrets(
            str(tmp_path), max_file_bytes=bad, json_output=True))
        assert parsed["error"] == "max_file_bytes must be a positive integer"


def test_generate_baseline_honours_max_file_bytes(tmp_path):
    _write(tmp_path, ".guardx.toml",
           "[scan_secrets]\nmax_file_bytes = 2000000\n")
    _write_sized_file_with_secret(tmp_path, "medium_bundle.js", 1_500_000)
    baseline = server.generate_baseline(str(tmp_path))
    # One finding hashed: a single non-empty baseline line.
    assert baseline.strip() and "\n" not in baseline.strip()
    assert server.generate_baseline(
        str(tmp_path), max_file_bytes=500_000) == ""


def test_json_config_carries_default_max_file_bytes(tmp_path):
    _write(tmp_path, "app.py", "x = 1\n")
    _write(tmp_path, ".guardx.toml", "[scan_secrets]\nexclude = \"vendor/*\"\n")
    report = json.loads(server.scan_secrets(str(tmp_path),
                                            json_output=True))
    assert report["config"]["max_file_bytes"] == 1_000_000
