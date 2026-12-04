import asyncio
import glob
import io
import os
import shutil
import subprocess
import tarfile
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

import httpx

from tools_runner import check_tools_status, refresh_windows_path

BUILTIN_TOOLS = frozenset(
    {
        "phone-recon",
        "breach-exposure",
        "pgp-keyservers",
        "rich-profiles",
        "public-records",
        "web-people-search",
        "domain-intel",
    }
)

# Ordered list of (tool_id, pipx_package_name)
PIPX_TOOLS: List[Tuple[str, str]] = [
    ("user-scanner", "user-scanner"),
    ("holehe", "holehe"),
    ("maigret", "maigret"),
    ("ghunt", "ghunt"),
    ("social-analyzer", "social-analyzer"),
    ("waybackpy", "waybackpy"),
    ("sherlock", "sherlock-project"),
    ("yt-dlp", "yt-dlp"),
    ("instaloader", "instaloader"),
    ("ignorant", "ignorant"),
    ("socialscan", "socialscan"),
]

PHONEINFOGA_RELEASES_API = "https://api.github.com/repos/sundowndev/phoneinfoga/releases/latest"
PHONEINFOGA_FALLBACK_URL = (
    "https://github.com/sundowndev/phoneinfoga/releases/latest/download/phoneinfoga_Windows_x86_64.tar.gz"
)
PHONEINFOGA_ASSET_NAME = "phoneinfoga_Windows_x86_64.tar.gz"

LogCallback = Optional[Callable[[str], Awaitable[None]]]


def _local_bin_dir() -> Path:
    return Path.home() / ".local" / "bin"


def _ensure_dir_in_process_path(directory: Path) -> None:
    dir_str = str(directory)
    current = os.environ.get("PATH", "")
    parts = [p for p in current.split(os.pathsep) if p]
    if not any(os.path.normcase(os.path.normpath(p)) == os.path.normcase(os.path.normpath(dir_str)) for p in parts):
        os.environ["PATH"] = dir_str + (os.pathsep + current if current else "")


def _ensure_local_bin_on_windows_path() -> Path:
    local_bin = _local_bin_dir()
    local_bin.mkdir(parents=True, exist_ok=True)
    _ensure_dir_in_process_path(local_bin)

    if os.name != "nt":
        return local_bin

    try:
        import winreg

        dir_str = str(local_bin)
        norm_target = os.path.normcase(os.path.normpath(dir_str))
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Environment", 0, winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            try:
                existing, reg_type = winreg.QueryValueEx(key, "Path")
            except OSError:
                existing, reg_type = "", winreg.REG_EXPAND_SZ
            entries = [p for p in (existing or "").split(";") if p.strip()]
            expanded_norm = {
                os.path.normcase(os.path.normpath(os.path.expandvars(p.strip()))) for p in entries
            }
            if norm_target not in expanded_norm:
                new_val = ";".join([*entries, dir_str])
                winreg.SetValueEx(key, "Path", 0, reg_type or winreg.REG_EXPAND_SZ, new_val)
    except Exception:
        pass
    return local_bin


def _refresh_all_paths() -> str:
    merged = refresh_windows_path()
    local_bin = _local_bin_dir()
    if local_bin.exists():
        _ensure_dir_in_process_path(local_bin)
    if os.name == "nt":
        # Also include user Python Scripts folders if present so pip/pipx shims are visible immediately
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            for scripts_dir in sorted(glob.glob(os.path.join(appdata, "Python", "Python*", "Scripts")), reverse=True):
                if os.path.isdir(scripts_dir):
                    _ensure_dir_in_process_path(Path(scripts_dir))
    return merged


def get_missing_external_tools() -> List[str]:
    """Return IDs of external CLI tools that are currently not installed."""
    status = check_tools_status()
    tools = status.get("tools") or {}
    return [
        tid
        for tid, info in tools.items()
        if tid not in BUILTIN_TOOLS and not info.get("installed")
    ]


async def _emit(log_cb: LogCallback, line: str) -> None:
    if not log_cb:
        return
    try:
        res = log_cb(line)
        if asyncio.iscoroutine(res):
            await res
    except Exception:
        pass


async def _run_cmd(
    cmd: List[str],
    log_cb: LogCallback = None,
    timeout: int = 300,
    stream_output: bool = True,
) -> Tuple[int, List[str]]:
    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONUTF8"] = "1"
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONWARNINGS"] = "ignore"
    env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"

    kwargs: Dict[str, Any] = {
        "stdout": asyncio.subprocess.PIPE,
        "stderr": asyncio.subprocess.STDOUT,
        "env": env,
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    lines: List[str] = []
    try:
        proc = await asyncio.create_subprocess_exec(*cmd, **kwargs)
    except FileNotFoundError:
        msg = f"[WARN] Command not found: {cmd[0]}"
        if stream_output:
            await _emit(log_cb, msg)
        return -1, [msg]
    except Exception as exc:
        msg = f"[ERROR] Failed to launch {cmd[0]}: {exc}"
        if stream_output:
            await _emit(log_cb, msg)
        return -1, [msg]

    async def _read() -> None:
        assert proc.stdout is not None
        buf = ""
        while True:
            chunk = await proc.stdout.read(1024)
            if not chunk:
                break
            buf += chunk.decode("utf-8", errors="replace")
            while "\n" in buf or "\r" in buf:
                idx_n = buf.find("\n")
                idx_r = buf.find("\r")
                if idx_n == -1:
                    idx = idx_r
                elif idx_r == -1:
                    idx = idx_n
                else:
                    idx = min(idx_n, idx_r)
                line = buf[:idx].strip()
                buf = buf[idx + 1 :]
                if line and len(line) > 1:
                    lines.append(line)
                    if len(lines) > 200:
                        del lines[:-200]
                    if stream_output:
                        await _emit(log_cb, f"  {line}")
        if buf.strip():
            line = buf.strip()
            lines.append(line)
            if stream_output:
                await _emit(log_cb, f"  {line}")

    try:
        await asyncio.wait_for(_read(), timeout=timeout)
        rc = await proc.wait()
        return rc, lines
    except asyncio.TimeoutError:
        try:
            proc.kill()
            await proc.wait()
        except Exception:
            pass
        msg = f"[TIMEOUT] Command timed out after {timeout}s: {' '.join(cmd)}"
        if stream_output:
            await _emit(log_cb, msg)
        lines.append(msg)
        return -1, lines
    except Exception as exc:
        msg = f"[ERROR] Command error: {exc}"
        if stream_output:
            await _emit(log_cb, msg)
        lines.append(msg)
        return -1, lines


async def _find_real_python() -> Tuple[Optional[str], Optional[str]]:
    """Locate a working Python 3 executable, excluding the Windows Store stub."""
    candidates: List[str] = []
    seen: set[str] = set()

    def _add(p: str) -> None:
        if not p:
            return
        norm = os.path.normcase(os.path.normpath(p))
        if "windowsapps" in norm:
            return
        if norm not in seen and os.path.isfile(p):
            seen.add(norm)
            candidates.append(p)

    exe_names = ["python.exe", "python3.exe"] if os.name == "nt" else ["python3", "python"]
    for path_dir in os.environ.get("PATH", "").split(os.pathsep):
        path_dir = path_dir.strip().strip('"')
        if not path_dir:
            continue
        for name in exe_names:
            _add(os.path.join(path_dir, name))

    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA", "")
        prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        search_globs = [
            os.path.join(local_app, "Programs", "Python", "Python3*", "python.exe") if local_app else "",
            os.path.join(prog_files, "Python3*", "python.exe"),
            r"C:\Python3*\python.exe",
        ]
        for pattern in search_globs:
            if not pattern:
                continue
            for match in sorted(glob.glob(pattern), reverse=True):
                _add(match)

    for cand in candidates:
        rc, out = await _run_cmd([cand, "--version"], stream_output=False, timeout=10)
        if rc == 0:
            joined = " ".join(out).strip()
            if "python 3." in joined.lower():
                return cand, joined
    return None, None


async def _ensure_social_analyzer_cmd(python_exe: Optional[str], log_cb: LogCallback) -> bool:
    """Create %USERPROFILE%\\.local\\bin\\social-analyzer.cmd on Windows if missing."""
    if os.name != "nt":
        return True

    local_bin = _ensure_local_bin_on_windows_path()
    cmd_path = local_bin / "social-analyzer.cmd"
    if cmd_path.is_file():
        return True

    venv_candidates: List[Path] = []
    if python_exe:
        rc, out = await _run_cmd(
            [python_exe, "-m", "pipx", "environment", "--value", "PIPX_LOCAL_VENVS"],
            stream_output=False,
            timeout=15,
        )
        if rc == 0 and out:
            venv_root = Path(out[-1].strip())
            venv_candidates.append(venv_root / "social-analyzer" / "Scripts" / "python.exe")

    local_app = os.environ.get("LOCALAPPDATA", "")
    if local_app:
        venv_candidates.append(Path(local_app) / "pipx" / "pipx" / "venvs" / "social-analyzer" / "Scripts" / "python.exe")
    venv_candidates.append(Path.home() / "pipx" / "venvs" / "social-analyzer" / "Scripts" / "python.exe")
    venv_candidates.append(Path.home() / ".local" / "pipx" / "venvs" / "social-analyzer" / "Scripts" / "python.exe")

    venv_py = next((p for p in venv_candidates if p.is_file()), None)
    if not venv_py:
        return False

    script_in_bin = local_bin / "social-analyzer"
    script_in_venv = venv_py.parent / "social-analyzer"
    if script_in_bin.is_file():
        cmd_content = f'@echo off\r\n"{venv_py}" "%~dp0social-analyzer" %*\r\n'
    elif script_in_venv.is_file():
        cmd_content = f'@echo off\r\n"{venv_py}" "{script_in_venv}" %*\r\n'
    else:
        return False

    try:
        cmd_path.write_text(cmd_content, encoding="utf-8")
        await _emit(log_cb, f"[OK] Created Windows shim: {cmd_path}")
        return True
    except Exception as exc:
        await _emit(log_cb, f"[WARN] Could not write {cmd_path}: {exc}")
        return False


async def _install_phoneinfoga(log_cb: LogCallback) -> bool:
    """Download latest phoneinfoga Windows tarball from GitHub and extract phoneinfoga.exe."""
    local_bin = _ensure_local_bin_on_windows_path()
    dest_exe = local_bin / "phoneinfoga.exe"

    download_url = PHONEINFOGA_FALLBACK_URL
    headers = {
        "User-Agent": "PeopleOSINTConsole-Installer/2.1",
        "Accept": "application/vnd.github+json",
    }

    try:
        async with httpx.AsyncClient(timeout=30.0, follow_redirects=True) as client:
            try:
                rel_resp = await client.get(PHONEINFOGA_RELEASES_API, headers=headers)
                if rel_resp.status_code == 200:
                    rel_data = rel_resp.json()
                    tag = rel_data.get("tag_name") or "latest"
                    for asset in rel_data.get("assets") or []:
                        name = asset.get("name") or ""
                        if name.lower() == PHONEINFOGA_ASSET_NAME.lower() and asset.get("browser_download_url"):
                            download_url = asset["browser_download_url"]
                            await _emit(log_cb, f"[Step 4/6] Resolved PhoneInfoga release {tag}: {name}")
                            break
                else:
                    await _emit(
                        log_cb,
                        f"[Step 4/6] GitHub API returned HTTP {rel_resp.status_code}; using direct latest release URL.",
                    )
            except Exception as api_exc:
                await _emit(log_cb, f"[Step 4/6] GitHub API lookup skipped ({api_exc}); using direct latest release URL.")

            await _emit(log_cb, f"[Step 4/6] Downloading {download_url} ...")
            dl_resp = await client.get(
                download_url,
                headers={"User-Agent": "PeopleOSINTConsole-Installer/2.1"},
                timeout=120.0,
            )
            dl_resp.raise_for_status()
            archive_bytes = dl_resp.content

        extracted = False
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile() and Path(member.name).name.lower() == "phoneinfoga.exe":
                    src = tf.extractfile(member)
                    if src is not None:
                        data = src.read()
                        dest_exe.write_bytes(data)
                        extracted = True
                        await _emit(log_cb, f"[OK] Extracted phoneinfoga.exe ({len(data):,} bytes) -> {dest_exe}")
                        break

        if not extracted:
            await _emit(log_cb, "[WARN] phoneinfoga.exe was not found inside the downloaded archive.")
            return False
        return dest_exe.is_file() and dest_exe.stat().st_size > 0
    except Exception as exc:
        await _emit(log_cb, f"[WARN] PhoneInfoga installation failed: {exc}")
        return False


async def _install_exiftool(log_cb: LogCallback) -> bool:
    """Install OliverBetz.ExifTool via winget on Windows."""
    winget = shutil.which("winget")
    if not winget:
        await _emit(log_cb, "[WARN] winget is not available; skipping ExifTool auto-install.")
        return False
    await _emit(log_cb, "[Step 5/6] Installing ExifTool via winget (OliverBetz.ExifTool)...")
    rc, _ = await _run_cmd(
        [
            winget,
            "install",
            "--id",
            "OliverBetz.ExifTool",
            "-e",
            "--accept-source-agreements",
            "--accept-package-agreements",
        ],
        log_cb=log_cb,
        timeout=300,
    )
    _refresh_all_paths()
    if rc == 0 or shutil.which("exiftool"):
        await _emit(log_cb, "[OK] ExifTool installed.")
        return True
    await _emit(log_cb, f"[WARN] ExifTool winget install exited with code {rc}.")
    return False


async def install_missing_prerequisites(log_cb: LogCallback = None) -> Dict[str, Any]:
    """Idempotently install all missing external Windows OSINT CLI prerequisites."""
    errors: List[str] = []
    _refresh_all_paths()
    _ensure_local_bin_on_windows_path()

    # Repair social-analyzer.cmd shim first if social-analyzer is already installed in pipx
    if os.name == "nt" and not shutil.which("social-analyzer"):
        py_pre, _ = await _find_real_python()
        await _ensure_social_analyzer_cmd(py_pre, log_cb)

    initial_missing = get_missing_external_tools()
    if not initial_missing:
        await _emit(log_cb, "[OK] All external OSINT CLI tools are already installed!")
        final_status = check_tools_status()
        return {
            "installed_now": [],
            "still_missing": [],
            "missing": [],
            "installed_count": final_status["installed_count"],
            "total_count": final_status["total_count"],
            "tools": final_status["tools"],
            "errors": [],
        }

    await _emit(
        log_cb,
        f"[SETUP] Found {len(initial_missing)} missing external tool(s): {', '.join(initial_missing)}",
    )

    missing_set = set(initial_missing)
    missing_pipx_tools = [(tid, pkg) for tid, pkg in PIPX_TOOLS if tid in missing_set]

    python_exe: Optional[str] = None
    pipx_ready = False

    # Step 1: Check / install Python
    if missing_pipx_tools:
        await _emit(log_cb, "[Step 1/6] Checking for Python 3 installation...")
        python_exe, py_ver = await _find_real_python()
        if python_exe:
            await _emit(log_cb, f"[OK] Found {py_ver} at {python_exe}")
        else:
            winget = shutil.which("winget")
            if winget:
                await _emit(log_cb, "[Step 1/6] Python not found. Installing Python 3.12 via winget...")
                rc, _ = await _run_cmd(
                    [
                        winget,
                        "install",
                        "--id",
                        "Python.Python.3.12",
                        "-e",
                        "--accept-source-agreements",
                        "--accept-package-agreements",
                    ],
                    log_cb=log_cb,
                    timeout=300,
                )
                _refresh_all_paths()
                python_exe, py_ver = await _find_real_python()
                if python_exe:
                    await _emit(log_cb, f"[OK] Installed {py_ver} at {python_exe}")
                else:
                    msg = f"Python 3.12 winget install finished (exit {rc}), but python.exe was not detected on PATH."
                    errors.append(msg)
                    await _emit(log_cb, f"[WARN] {msg}")
            else:
                msg = "Python 3 not found and winget is unavailable; cannot auto-install Python CLI tools."
                errors.append(msg)
                await _emit(log_cb, f"[WARN] {msg}")
    else:
        await _emit(log_cb, "[Step 1/6] All Python CLI tools are already installed; skipping Python check.")

    # Step 2: Ensure pipx is installed
    if missing_pipx_tools and python_exe:
        await _emit(log_cb, "[Step 2/6] Checking pipx installation...")
        rc, out = await _run_cmd([python_exe, "-m", "pipx", "--version"], stream_output=False, timeout=20)
        if rc == 0:
            ver = out[-1] if out else "installed"
            await _emit(log_cb, f"[OK] pipx ready ({ver})")
            pipx_ready = True
        else:
            await _emit(log_cb, "[Step 2/6] Installing pipx via pip (--user --upgrade pipx)...")
            rc_pip, _ = await _run_cmd(
                [python_exe, "-m", "pip", "install", "--user", "--upgrade", "pipx"],
                log_cb=log_cb,
                timeout=180,
            )
            if rc_pip == 0:
                await _emit(log_cb, "[Step 2/6] Running 'python -m pipx ensurepath'...")
                await _run_cmd([python_exe, "-m", "pipx", "ensurepath"], log_cb=log_cb, timeout=60)
                _refresh_all_paths()
                rc_chk, out_chk = await _run_cmd([python_exe, "-m", "pipx", "--version"], stream_output=False, timeout=20)
                if rc_chk == 0:
                    await _emit(log_cb, f"[OK] pipx installed ({out_chk[-1] if out_chk else 'ready'})")
                    pipx_ready = True
                else:
                    msg = "pipx installed via pip, but 'python -m pipx --version' still failed."
                    errors.append(msg)
                    await _emit(log_cb, f"[WARN] {msg}")
            else:
                msg = f"Failed to install pipx via pip (exit {rc_pip})."
                errors.append(msg)
                await _emit(log_cb, f"[WARN] {msg}")
    elif missing_pipx_tools:
        await _emit(log_cb, "[Step 2/6] Skipping pipx setup because Python is unavailable.")
    else:
        await _emit(log_cb, "[Step 2/6] Skipping pipx setup (no Python CLI tools missing).")

    # Step 3: Install missing Python CLI tools via pipx
    if missing_pipx_tools and python_exe and pipx_ready:
        await _emit(log_cb, f"[Step 3/6] Installing {len(missing_pipx_tools)} Python CLI tool(s) via pipx...")
        for idx, (tool_id, pkg) in enumerate(missing_pipx_tools, start=1):
            try:
                if shutil.which(tool_id):
                    await _emit(log_cb, f"[Step 3/6] ({idx}/{len(missing_pipx_tools)}) {tool_id} already on PATH; skipping.")
                    continue
                await _emit(log_cb, f"[Step 3/6] ({idx}/{len(missing_pipx_tools)}) Installing {tool_id} ({pkg})...")
                rc, _ = await _run_cmd(
                    [python_exe, "-m", "pipx", "install", pkg],
                    log_cb=log_cb,
                    timeout=300,
                )
                if rc != 0 and tool_id == "ghunt":
                    await _emit(
                        log_cb,
                        "[Step 3/6] ghunt failed on default Python; retrying with --python 3.12 --fetch-python=missing...",
                    )
                    rc, retry_out = await _run_cmd(
                        [python_exe, "-m", "pipx", "install", "--python", "3.12", "--fetch-python=missing", pkg],
                        log_cb=log_cb,
                        timeout=360,
                    )
                    if rc != 0 and any("unrecognized arguments: --fetch-python" in l for l in retry_out):
                        await _emit(log_cb, "[Step 3/6] Retrying ghunt with legacy --fetch-missing-python flag...")
                        rc, _ = await _run_cmd(
                            [python_exe, "-m", "pipx", "install", "--python", "3.12", "--fetch-missing-python", pkg],
                            log_cb=log_cb,
                            timeout=360,
                        )
                if tool_id == "social-analyzer":
                    await _ensure_social_analyzer_cmd(python_exe, log_cb)
                _refresh_all_paths()
                if rc == 0 or shutil.which(tool_id):
                    await _emit(log_cb, f"[OK] {tool_id} installed.")
                else:
                    msg = f"{tool_id} ({pkg}) failed to install (exit {rc})."
                    errors.append(msg)
                    await _emit(log_cb, f"[WARN] {msg}")
            except Exception as exc:
                msg = f"{tool_id} install error: {exc}"
                errors.append(msg)
                await _emit(log_cb, f"[WARN] {msg}")
    elif missing_pipx_tools:
        await _emit(log_cb, "[Step 3/6] Skipping Python CLI tool installs (Python or pipx unavailable).")
    else:
        await _emit(log_cb, "[Step 3/6] No Python CLI tools missing.")

    # Step 4: PhoneInfoga binary from GitHub Releases
    if "phoneinfoga" in missing_set and not shutil.which("phoneinfoga"):
        ok_pi = await _install_phoneinfoga(log_cb)
        if not ok_pi:
            errors.append("phoneinfoga installation failed.")
    else:
        await _emit(log_cb, "[Step 4/6] phoneinfoga already installed; skipping.")

    # Step 5: ExifTool via winget
    if "exiftool" in missing_set and not shutil.which("exiftool"):
        ok_ex = await _install_exiftool(log_cb)
        if not ok_ex:
            errors.append("exiftool installation failed.")
    else:
        await _emit(log_cb, "[Step 5/6] exiftool already installed; skipping.")

    # Step 6: Refresh PATH and return updated status
    await _emit(log_cb, "[Step 6/6] Refreshing Windows PATH and verifying installed tools...")
    _refresh_all_paths()
    final_status = check_tools_status()
    still_missing = [
        tid
        for tid, info in (final_status.get("tools") or {}).items()
        if tid not in BUILTIN_TOOLS and not info.get("installed")
    ]
    installed_now = [tid for tid in initial_missing if tid not in still_missing]

    summary_line = (
        f"[SUMMARY] Ready: {final_status['installed_count']}/{final_status['total_count']} tools | "
        f"Installed now ({len(installed_now)}): {', '.join(installed_now) or 'none'} | "
        f"Still missing ({len(still_missing)}): {', '.join(still_missing) or 'none'}"
    )
    await _emit(log_cb, summary_line)

    return {
        "installed_now": installed_now,
        "still_missing": still_missing,
        "missing": still_missing,
        "installed_count": final_status["installed_count"],
        "total_count": final_status["total_count"],
        "tools": final_status["tools"],
        "errors": errors,
    }
