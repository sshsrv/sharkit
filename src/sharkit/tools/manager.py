from __future__ import annotations

import hashlib
import json
import platform
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from sharkit.exceptions import ToolError
from sharkit.tools.base import ToolInstallSpec

INSTALL_TIMEOUT: int = 600

_ARCH_ALIASES = {
    "x86_64": "x86_64",
    "amd64": "x86_64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "armv7l": "armv7",
    "armv6l": "armv6",
    "i386": "i386",
    "i686": "i386",
    "x86": "i386",
}


def release_url_for(spec: ToolInstallSpec) -> str:
    """Expand the ``{os}``/``{arch}`` placeholders of a release URL.

    ``{os}`` is the platform name as reported by ``platform.system()`` (e.g.
    ``Linux``, ``Darwin``), ``{arch}`` the normalized CPU name (``x86_64``,
    ``arm64``, ``armv7``, ``armv6``, ``i386``).
    """
    if not spec.release_url:
        raise RuntimeError("Spec has no release_url")
    machine = platform.machine().lower()
    arch = _ARCH_ALIASES.get(machine, machine)
    return spec.release_url.format(os=platform.system(), arch=arch)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _is_sha(ref: str) -> bool:
    return len(ref) == 40 and all(ch in "0123456789abcdefABCDEF" for ch in ref)


class ToolManager:
    def __init__(self, tools_root: Path | None = None) -> None:
        if tools_root is None:
            tools_root = Path.home() / ".local" / "share" / "sharkit" / "tools"
        self._root = tools_root

    @property
    def root(self) -> Path:
        return self._root

    def install_path(self, name: str) -> Path:
        if not name or "/" in name or "\\" in name or name.startswith("."):
            raise ToolError(f"Invalid tool name: {name!r}")
        resolved = (self._root / name).resolve()
        if not str(resolved).startswith(str(self._root.resolve())):
            raise ToolError(f"Tool name escapes install root: {name!r}")
        return resolved

    def _marker_path(self, name: str) -> Path:
        return self.install_path(name) / ".installed"

    def is_installed(self, name: str) -> bool:
        return self._marker_path(name).exists()

    def _read_marker(self, name: str) -> dict[str, Any] | None:
        marker = self._marker_path(name)
        if not marker.exists():
            return None
        raw = marker.read_text(encoding="utf-8").strip()
        if not raw:
            return {"name": name}
        try:
            data = json.loads(raw)
        except (json.JSONDecodeError, ValueError):
            # Legacy plain-text marker: the file content is the tool name.
            return {"name": raw}
        if isinstance(data, dict):
            return data
        return {"name": raw}

    def _write_marker(self, name: str, data: dict[str, Any]) -> None:
        marker = self._marker_path(name)
        marker.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")

    def _git_head(self, repo_dir: Path) -> str:
        return self._run_capture(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            timeout=30,
        ).strip()

    def _checkout_ref(self, repo_dir: Path, ref: str) -> str:
        # Fetch the exact ref shallowly, then detach to it deterministically.
        self._run(
            ["git", "-C", str(repo_dir), "fetch", "--depth", "1", "origin", ref],
            timeout=INSTALL_TIMEOUT,
        )
        self._run(
            ["git", "-C", str(repo_dir), "checkout", "--detach", "FETCH_HEAD"],
            timeout=INSTALL_TIMEOUT,
        )
        head = self._git_head(repo_dir)
        if _is_sha(ref) and head.lower() != ref.lower():
            raise RuntimeError(
                f"Ref checkout verification mismatch: expected {ref}, got {head}"
            )
        # For named refs (tags/branches) FETCH_HEAD is the requested ref; record
        # and verify the resolved commit is what we checked out.
        resolved = self._run_capture(
            ["git", "-C", str(repo_dir), "rev-parse", "FETCH_HEAD^{commit}"],
            timeout=30,
        ).strip()
        if head.lower() != resolved.lower():
            raise RuntimeError(
                f"Ref checkout verification mismatch: HEAD {head} does not match "
                f"resolved ref {resolved}"
            )
        return head

    def _fetch_release(
        self, spec: ToolInstallSpec, dest: Path, on_progress: Any = None
    ) -> str | None:
        """Download a prebuilt release and unpack its binary into <dest>/bin.

        Returns the SHA-256 of the installed binary when a release was fetched,
        otherwise ``None``.
        """
        if not spec.release_bin:
            raise RuntimeError("release_url requires release_bin")
        url = release_url_for(spec)
        bin_dir = dest / "bin"
        bin_dir.mkdir(parents=True, exist_ok=True)
        if on_progress:
            on_progress(f"downloading {url.rsplit('/', 1)[-1]}...")
        with tempfile.NamedTemporaryFile(dir=dest, suffix=".download", delete=False) as fh:
            tmp_path = Path(fh.name)
            with urllib.request.urlopen(url, timeout=INSTALL_TIMEOUT) as response:
                shutil.copyfileobj(response, fh)
        try:
            if spec.sha256:
                actual = _sha256_file(tmp_path)
                expected = spec.sha256.lower()
                if actual.lower() != expected:
                    raise RuntimeError(
                        "Release SHA-256 mismatch for "
                        f"{spec.release_bin}: expected {expected}, got {actual}"
                    )
            self._unpack_release(tmp_path, bin_dir, spec.release_bin)
        finally:
            tmp_path.unlink(missing_ok=True)
        return _sha256_file(bin_dir / spec.release_bin)

    @staticmethod
    def _unpack_release(archive: Path, bin_dir: Path, release_bin: str) -> None:
        target = bin_dir / release_bin
        if tarfile.is_tarfile(archive):
            with tarfile.open(archive) as bundle:
                tar_member = next(
                    (
                        item
                        for item in bundle.getmembers()
                        if item.isfile() and Path(item.name).name == release_bin
                    ),
                    None,
                )
                if tar_member is None:
                    raise RuntimeError(f"{release_bin} not found in release archive")
                # Flatten any directory prefix so the path stays inside bin_dir.
                tar_member.name = release_bin
                bundle.extract(tar_member, path=bin_dir, filter="data")
        elif zipfile.is_zipfile(archive):
            with zipfile.ZipFile(archive) as bundle:
                zip_member = next(
                    (n for n in bundle.namelist() if Path(n).name == release_bin),
                    None,
                )
                if zip_member is None:
                    raise RuntimeError(f"{release_bin} not found in release archive")
                with bundle.open(zip_member) as source, target.open("wb") as sink:
                    shutil.copyfileobj(source, sink)
        else:
            shutil.copyfile(archive, target)
        target.chmod(target.stat().st_mode | 0o755)

    def install(
        self, name: str, spec: ToolInstallSpec, on_progress: Any = None
    ) -> tuple[bool, str]:
        dest = self.install_path(name)
        repo_dir = dest / "repo"
        venv_dir = dest / "venv"
        try:
            dest.mkdir(parents=True, exist_ok=True)
            commit: str | None = None
            if spec.git_url:
                if repo_dir.exists():
                    shutil.rmtree(repo_dir)
                if on_progress:
                    on_progress("cloning repository...")
                self._run(
                    ["git", "clone", "--depth", "1", spec.git_url, str(repo_dir)],
                    timeout=INSTALL_TIMEOUT,
                )
                if spec.ref:
                    if on_progress:
                        on_progress(f"checking out ref {spec.ref}...")
                    commit = self._checkout_ref(repo_dir, spec.ref)
                else:
                    commit = self._git_head(repo_dir)
            if spec.venv:
                if on_progress:
                    on_progress("creating virtual environment...")
                try:
                    self._run(
                        [sys.executable, "-m", "venv", str(venv_dir)],
                        timeout=INSTALL_TIMEOUT,
                    )
                except RuntimeError as exc:
                    if "ensurepip is not available" in str(exc):
                        raise RuntimeError(
                            f"{exc}\nHint: this Python cannot build venvs "
                            "with pip. Install the distro venv package "
                            "(e.g. apt install python3-venv) and retry."
                        ) from exc
                    raise
                pip = str(venv_dir / "bin" / "pip")
                if spec.requirements_file:
                    req = repo_dir / spec.requirements_file
                    if on_progress:
                        on_progress(f"installing requirements ({spec.requirements_file})...")
                    self._run([pip, "install", "-r", str(req)], timeout=INSTALL_TIMEOUT)
                if spec.pip_install_repo:
                    if not repo_dir.is_dir():
                        raise RuntimeError("pip_install_repo needs a cloned repository")
                    if on_progress:
                        on_progress("installing the cloned repository...")
                    self._run([pip, "install", str(repo_dir)], timeout=INSTALL_TIMEOUT)
                if spec.pip_args:
                    if on_progress:
                        on_progress("installing additional packages...")
                    self._run([pip, "install", *spec.pip_args], timeout=INSTALL_TIMEOUT)
            binary_sha256: str | None = None
            if spec.release_url:
                binary_sha256 = self._fetch_release(spec, dest, on_progress)
            marker: dict[str, Any] = {"name": name}
            if commit is not None:
                marker["commit"] = commit
            if spec.ref:
                marker["ref"] = spec.ref
            if spec.sha256:
                # spec.sha256 is the expected download digest (verified at install).
                marker["download_sha256"] = spec.sha256.lower()
            if binary_sha256 is not None:
                # Effective installed binary digest for verification.
                marker["sha256"] = binary_sha256
            if spec.release_bin:
                marker["release_bin"] = spec.release_bin
            self._write_marker(name, marker)
            return True, f'Tool "{name}" installed.'
        except KeyboardInterrupt:
            shutil.rmtree(dest, ignore_errors=True)
            return False, "Aborted"
        except Exception as e:
            shutil.rmtree(dest, ignore_errors=True)
            return False, f'Failed to install "{name}": {e}'

    def update(
        self, name: str, spec: ToolInstallSpec, on_progress: Any = None
    ) -> tuple[bool, str]:
        dest = self.install_path(name)
        repo_dir = dest / "repo"
        venv_dir = dest / "venv"
        if not self.is_installed(name):
            return False, f'Tool "{name}" is not installed.'
        try:
            commit: str | None = None
            if repo_dir.exists():
                if spec.ref:
                    if on_progress:
                        on_progress(f"checking out ref {spec.ref}...")
                    commit = self._checkout_ref(repo_dir, spec.ref)
                else:
                    if on_progress:
                        on_progress("pulling latest changes...")
                    self._run(
                        ["git", "-C", str(repo_dir), "pull", "--ff-only"],
                        timeout=INSTALL_TIMEOUT,
                    )
                    commit = self._git_head(repo_dir)
            if spec.venv and venv_dir.exists():
                pip = str(venv_dir / "bin" / "pip")
                if spec.requirements_file:
                    req = repo_dir / spec.requirements_file
                    if on_progress:
                        on_progress("upgrading requirements...")
                    self._run(
                        [pip, "install", "--upgrade", "-r", str(req)],
                        timeout=INSTALL_TIMEOUT,
                    )
                if spec.pip_install_repo and repo_dir.is_dir():
                    if on_progress:
                        on_progress("upgrading the cloned repository...")
                    self._run(
                        [pip, "install", "--upgrade", str(repo_dir)],
                        timeout=INSTALL_TIMEOUT,
                    )
                if spec.pip_args:
                    if on_progress:
                        on_progress("upgrading packages...")
                    self._run(
                        [pip, "install", "--upgrade", *spec.pip_args],
                        timeout=INSTALL_TIMEOUT,
                    )
            binary_sha256: str | None = None
            if spec.release_url:
                binary_sha256 = self._fetch_release(spec, dest, on_progress)
            # Refresh marker while preserving backwards compat with existing installs.
            marker = self._read_marker(name) or {"name": name}
            marker["name"] = name
            if commit is not None:
                marker["commit"] = commit
            if spec.ref:
                marker["ref"] = spec.ref
            elif "ref" in marker and spec.ref is None:
                # Keep existing marker data; no ref to enforce.
                pass
            if spec.sha256:
                marker["download_sha256"] = spec.sha256.lower()
            if binary_sha256 is not None:
                marker["sha256"] = binary_sha256
            if spec.release_bin:
                marker["release_bin"] = spec.release_bin
            self._write_marker(name, marker)
            return True, f'Tool "{name}" updated.'
        except KeyboardInterrupt:
            return False, "Aborted"
        except Exception as e:
            return False, f'Failed to update "{name}": {e}'

    def uninstall(self, name: str) -> tuple[bool, str]:
        dest = self.install_path(name)
        if not dest.exists():
            return False, f'Tool "{name}" is not installed.'
        try:
            shutil.rmtree(dest)
            return True, f'Tool "{name}" uninstalled.'
        except Exception as e:
            return False, f'Failed to uninstall "{name}": {e}'

    def verify(self, name: str, spec: ToolInstallSpec) -> tuple[bool, str]:
        """Verify an installed tool against its pinned ref/digest.

        Returns ``(ok, message)``. Checks the installed marker, git HEAD against
        the recorded ref when present, and the installed release binary digest
        against the recorded sha256 when present.
        """
        if not self.is_installed(name):
            return False, f'Tool "{name}" is not installed.'
        marker = self._read_marker(name)
        if marker is None:
            return False, f'Tool "{name}" has no install marker.'

        dest = self.install_path(name)
        repo_dir = dest / "repo"
        problems: list[str] = []

        recorded_ref = marker.get("ref")
        recorded_commit = marker.get("commit")
        if spec.ref or recorded_ref or recorded_commit:
            if not repo_dir.exists():
                problems.append("git repository is missing")
            else:
                try:
                    head = self._git_head(repo_dir)
                except Exception as e:
                    problems.append(f"could not read git HEAD: {e}")
                else:
                    expected_commit = recorded_commit
                    if spec.ref and _is_sha(spec.ref):
                        expected_commit = spec.ref
                    if expected_commit and head.lower() != str(expected_commit).lower():
                        problems.append(
                            f"git HEAD mismatch: expected {expected_commit}, got {head}"
                        )
                    if spec.ref and recorded_ref and str(recorded_ref) != spec.ref:
                        problems.append(
                            "pinned ref mismatch: "
                            f"marker has {recorded_ref!r}, spec has {spec.ref!r}"
                        )
                    if spec.ref and not recorded_ref and not recorded_commit:
                        # Legacy/unpinned marker but spec now requires a ref.
                        problems.append(
                            f"pinned ref {spec.ref!r} is not recorded in install marker"
                        )

        recorded_sha256 = marker.get("sha256")
        recorded_download = marker.get("download_sha256")
        if spec.sha256 or recorded_sha256 or recorded_download:
            if (
                spec.sha256
                and recorded_download
                and str(recorded_download).lower() != spec.sha256.lower()
            ):
                problems.append(
                    "recorded download sha256 mismatch: "
                    f"marker has {recorded_download}, spec has {spec.sha256.lower()}"
                )
            if spec.sha256 and not recorded_download and not recorded_sha256:
                problems.append(
                    f"pinned sha256 {spec.sha256.lower()!r} is not recorded in install marker"
                )
            release_bin = spec.release_bin or marker.get("release_bin")
            if not release_bin:
                problems.append("release binary name is not recorded")
            else:
                binary = dest / "bin" / str(release_bin)
                if not binary.exists():
                    problems.append(f"release binary is missing: {binary}")
                elif recorded_sha256:
                    actual = _sha256_file(binary)
                    if actual.lower() != str(recorded_sha256).lower():
                        problems.append(
                            "release binary digest mismatch: "
                            f"expected {recorded_sha256}, got {actual}"
                        )
                elif spec.sha256:
                    # Download was pinned but no binary digest recorded (legacy marker).
                    problems.append("release binary digest is not recorded in install marker")

        if problems:
            return False, f'Tool "{name}" verification failed: ' + "; ".join(problems)
        return True, f'Tool "{name}" verification ok.'

    def _run(self, cmd: list[str], *, timeout: int = 120) -> None:
        self._run_capture(cmd, timeout=timeout)

    def _run_capture(self, cmd: list[str], *, timeout: int = 120) -> str:
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout
            )
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(
                f"Command timed out after {timeout}s: {' '.join(cmd[:3])}"
            ) from exc
        if result.returncode != 0:
            stderr = result.stderr.strip() if result.stderr else ""
            stdout = result.stdout.strip() if result.stdout else ""
            raw = stderr or stdout or "No output"
            # Truncate long build output — keep last 20 lines where the actual error lives
            lines = raw.splitlines()
            detail = "\n".join(lines[-20:]) if len(lines) > 20 else raw
            raise RuntimeError(detail)
        return result.stdout
