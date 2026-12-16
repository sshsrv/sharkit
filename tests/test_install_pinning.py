from __future__ import annotations

import io
import tarfile
from pathlib import Path

from sharkit.tools.base import ToolInstallSpec
from sharkit.tools.manager import ToolManager, _sha256_file


def _make_tar(directory: Path, binary: str, content: bytes = b"#!/bin/sh\necho hi\n") -> Path:
    archive = directory / f"{binary}.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        info = tarfile.TarInfo(f"dist/{binary}")
        info.size = len(content)
        info.mode = 0o755
        bundle.addfile(info, io.BytesIO(content))
    return archive


def test_ref_checkout_called_and_head_mismatch_fails(tmp_path, monkeypatch):
    mgr = ToolManager(tools_root=tmp_path / "tools")
    calls: list[list[str]] = []
    ref = "a38ba54fda799cd786a2ab67a50143e1a63169e6"

    def fake_run_capture(self, cmd, *, timeout=120):
        calls.append(list(cmd))
        if cmd[:3] == ["git", "clone", "--depth"]:
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return ""
        if cmd[-2:] == ["rev-parse", "HEAD"]:
            return "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n"
        if any(str(x).endswith("FETCH_HEAD^{commit}") for x in cmd):
            return "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef\n"
        return ""

    monkeypatch.setattr(ToolManager, "_run_capture", fake_run_capture)
    spec = ToolInstallSpec(git_url="https://example.com/x.git", ref=ref, venv=False)

    ok, msg = mgr.install("x", spec)

    assert ok is False
    assert "mismatch" in msg.lower()
    assert mgr.is_installed("x") is False
    assert any("fetch" in c and ref in c for c in calls)
    assert any("checkout" in c and "FETCH_HEAD" in c for c in calls)


def test_sha256_mismatch_fails(tmp_path):
    mgr = ToolManager(tools_root=tmp_path / "tools")
    archive = _make_tar(tmp_path, "toolbin")
    spec = ToolInstallSpec(
        git_url=None,
        venv=False,
        release_url=f"file://{archive}",
        release_bin="toolbin",
        sha256="0" * 64,
    )

    ok, msg = mgr.install("x", spec)

    assert ok is False
    assert "mismatch" in msg.lower()
    assert mgr.is_installed("x") is False


def test_verify_ok_and_mismatch_on_existing_install(tmp_path, monkeypatch):
    mgr = ToolManager(tools_root=tmp_path / "tools")
    ref = "a38ba54fda799cd786a2ab67a50143e1a63169e6"
    state = {"head": ref}

    def fake_run_capture(self, cmd, *, timeout=120):
        if cmd[:3] == ["git", "clone", "--depth"]:
            Path(cmd[-1]).mkdir(parents=True, exist_ok=True)
            return ""
        if cmd[-2:] == ["rev-parse", "HEAD"]:
            return state["head"] + "\n"
        if any(str(x).endswith("FETCH_HEAD^{commit}") for x in cmd):
            return ref + "\n"
        return ""

    monkeypatch.setattr(ToolManager, "_run_capture", fake_run_capture)
    spec = ToolInstallSpec(git_url="https://example.com/x.git", ref=ref, venv=False)

    ok, msg = mgr.install("x", spec)
    assert ok is True, msg

    ok, msg = mgr.verify("x", spec)
    assert ok is True
    assert "ok" in msg.lower()

    state["head"] = "b" * 40
    ok, msg = mgr.verify("x", spec)
    assert ok is False
    assert "mismatch" in msg.lower()


def test_verify_release_binary_digest_mismatch(tmp_path):
    mgr = ToolManager(tools_root=tmp_path / "tools")
    archive = _make_tar(tmp_path, "toolbin", b"original-binary")
    download_sha = _sha256_file(archive)
    spec = ToolInstallSpec(
        git_url=None,
        venv=False,
        release_url=f"file://{archive}",
        release_bin="toolbin",
        sha256=download_sha,
    )

    ok, msg = mgr.install("x", spec)
    assert ok is True, msg

    ok, msg = mgr.verify("x", spec)
    assert ok is True, msg

    # Tamper with the installed binary.
    binary = mgr.install_path("x") / "bin" / "toolbin"
    binary.write_bytes(b"tampered")
    ok, msg = mgr.verify("x", spec)
    assert ok is False
    assert "digest mismatch" in msg.lower()


def test_legacy_plain_marker_accepted(tmp_path):
    mgr = ToolManager(tools_root=tmp_path / "tools")
    dest = mgr.install_path("x")
    dest.mkdir(parents=True)
    (dest / ".installed").write_text("x")

    assert mgr.is_installed("x") is True
    marker = mgr._read_marker("x")
    assert marker == {"name": "x"}

    # Unpinned spec: nothing to verify against, legacy marker is accepted.
    spec = ToolInstallSpec(git_url="https://example.com/x.git")
    ok, msg = mgr.verify("x", spec)
    assert ok is True
    assert "ok" in msg.lower()
