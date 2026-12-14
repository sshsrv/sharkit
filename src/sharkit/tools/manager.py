from __future__ import annotations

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

    def is_installed(self, name: str) -> bool:
        return (self.install_path(name) / ".installed").exists()

    def _fetch_release(
        self, spec: ToolInstallSpec, dest: Path, on_progress: Any = None
    ) -> None:
        """Download a prebuilt release and unpack its binary into <dest>/bin."""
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
            self._unpack_release(tmp_path, bin_dir, spec.release_bin)
        finally:
            tmp_path.unlink(missing_ok=True)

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
            if spec.git_url:
                if repo_dir.exists():
                    shutil.rmtree(repo_dir)
                if on_progress:
                    on_progress("cloning repository...")
                self._run(
                    ["git", "clone", "--depth", "1", spec.git_url, str(repo_dir)],
                    timeout=INSTALL_TIMEOUT,
                )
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
            if spec.release_url:
                self._fetch_release(spec, dest, on_progress)
            dest.joinpath(".installed").write_text(name)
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
            if repo_dir.exists():
                if on_progress:
                    on_progress("pulling latest changes...")
                self._run(
                    ["git", "-C", str(repo_dir), "pull", "--ff-only"],
                    timeout=INSTALL_TIMEOUT,
                )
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
            if spec.release_url:
                self._fetch_release(spec, dest, on_progress)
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

    def _run(self, cmd: list[str], *, timeout: int = 120) -> None:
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
