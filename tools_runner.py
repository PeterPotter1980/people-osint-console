import asyncio
import json
import os
import re
import shutil
import subprocess
import sys
import time
import uuid
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

BASE_WRITABLE_DIR = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).parent
RUNS_DIR = BASE_WRITABLE_DIR / "runs"
RUNS_DIR.mkdir(exist_ok=True)


@dataclass
class ToolDef:
    id: str
    name: str
    purpose: str
    seeds: List[str]  # e.g. ["email", "username", "url", "image"]
    default_timeout: int = 90


TOOL_DEFS: Dict[str, ToolDef] = {
    "user-scanner": ToolDef(
        id="user-scanner",
        name="user-scanner",
        purpose="Email & username registration scanner (2,720+ vectors)",
        seeds=["email", "username"],
        default_timeout=120,
    ),
    "holehe": ToolDef(
        id="holehe",
        name="holehe",
        purpose="Email-to-account registration checker (120+ sites)",
        seeds=["email"],
        default_timeout=90,
    ),
    "ghunt": ToolDef(
        id="ghunt",
        name="ghunt",
        purpose="Google account & Gaia ID footprinting",
        seeds=["email"],
        default_timeout=90,
    ),
    "maigret": ToolDef(
        id="maigret",
        name="maigret",
        purpose="Deep username enumeration & metadata parser (3,000+ sites)",
        seeds=["username"],
        default_timeout=150,
    ),
    "social-analyzer": ToolDef(
        id="social-analyzer",
        name="social-analyzer",
        purpose="Cross-platform profile correlation",
        seeds=["username"],
        default_timeout=120,
    ),
    "waybackpy": ToolDef(
        id="waybackpy",
        name="waybackpy",
        purpose="Wayback Machine archival lookup",
        seeds=["url"],
        default_timeout=60,
    ),
    "exiftool": ToolDef(
        id="exiftool",
        name="exiftool",
        purpose="Image & document metadata extractor",
        seeds=["image"],
        default_timeout=30,
    ),
    "phoneinfoga": ToolDef(
        id="phoneinfoga",
        name="phoneinfoga",
        purpose="Phone number carrier & dork scanner",
        seeds=["phone"],
        default_timeout=60,
    ),
    "sherlock": ToolDef(
        id="sherlock",
        name="sherlock",
        purpose="Fast cross-platform username scanner (400+ sites)",
        seeds=["username"],
        default_timeout=120,
    ),
    "yt-dlp": ToolDef(
        id="yt-dlp",
        name="yt-dlp",
        purpose="Public YouTube/social video & channel metadata extractor",
        seeds=["url"],
        default_timeout=45,
    ),
    "instaloader": ToolDef(
        id="instaloader",
        name="instaloader",
        purpose="Public Instagram profile & bio metadata extractor",
        seeds=["username"],
        default_timeout=60,
    ),
    "ignorant": ToolDef(
        id="ignorant",
        name="ignorant",
        purpose="Phone-to-account registration checker",
        seeds=["phone"],
        default_timeout=60,
    ),
    "socialscan": ToolDef(
        id="socialscan",
        name="socialscan",
        purpose="Fast email & username registration checker",
        seeds=["email", "username"],
        default_timeout=45,
    ),
    "phone-recon": ToolDef(
        id="phone-recon",
        name="phone-recon (libphonenumber)",
        purpose="Offline phone geo, carrier, timezone, line-type & messenger links",
        seeds=["phone"],
        default_timeout=15,
    ),
    "breach-exposure": ToolDef(
        id="breach-exposure",
        name="breach-exposure (XposedOrNot/LeakCheck/Cavalier/COMB/GitHub)",
        purpose="5-source zero-key breach, infostealer, COMB & public code-leak scanner",
        seeds=["email", "username"],
        default_timeout=45,
    ),
    "web-people-search": ToolDef(
        id="web-people-search",
        name="web-people-search (DDG + Yahoo People Search)",
        purpose="Passive web people search via DuckDuckGo & Yahoo for profiles, bios & locations",
        seeds=["full_name", "email"],
        default_timeout=45,
    ),
    "pgp-keyservers": ToolDef(
        id="pgp-keyservers",
        name="pgp-keyservers (Ubuntu + Proton + VKS)",
        purpose="Zero-key OpenPGP keyserver lookup for real names, alt emails & keys",
        seeds=["email"],
        default_timeout=30,
    ),
    "rich-profiles": ToolDef(
        id="rich-profiles",
        name="rich-profiles (Keybase/Bluesky/GitHub/Mastodon/GitLab)",
        purpose="High-precision JSON profile, Mastodon/GitLab, crypto proof & infostealer lookup",
        seeds=["username", "email"],
        default_timeout=45,
    ),
    "public-records": ToolDef(
        id="public-records",
        name="public-records (FEC/NPI/SEC/ORCID/PubMed/Wikipedia)",
        purpose="US public records, academic ORCID/OpenAlex/PubMed/Crossref & Wikipedia lookup",
        seeds=["full_name"],
        default_timeout=45,
    ),
    "domain-intel": ToolDef(
        id="domain-intel",
        name="domain-intel (DoH MX/DMARC + RDAP + WebFinger)",
        purpose="Zero-key DNS-over-HTTPS MX/SPF/DMARC/BIMI, Bluesky DID, WebFinger & custom domain RDAP",
        seeds=["email", "url"],
        default_timeout=30,
    ),
}


def refresh_windows_path() -> str:
    """Merge Machine and User PATH on Windows so newly installed tools are visible."""
    if os.name != "nt":
        return os.environ.get("PATH", "")
    try:
        import winreg

        parts = []
        for root, subkey in [
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
            (winreg.HKEY_CURRENT_USER, r"Environment"),
        ]:
            try:
                with winreg.OpenKey(root, subkey) as key:
                    val, _ = winreg.QueryValueEx(key, "Path")
                    if val:
                        parts.append(os.path.expandvars(val))
            except OSError:
                pass
        if parts:
            merged = ";".join(parts)
            os.environ["PATH"] = merged
            return merged
    except Exception:
        pass
    return os.environ.get("PATH", "")


def check_tools_status() -> Dict[str, Any]:
    refresh_windows_path()
    installed = {}
    missing = []
    for tid, tdef in TOOL_DEFS.items():
        if tid == "phone-recon":
            path = "built-in (phonenumbers)"
        elif tid == "breach-exposure":
            path = "built-in (XposedOrNot + LeakCheck + Cavalier + COMB + GitHub)"
        elif tid == "web-people-search":
            path = "built-in (DuckDuckGo + Yahoo HTML)"
        elif tid == "pgp-keyservers":
            path = "built-in (Ubuntu HKP + Proton + VKS)"
        elif tid == "rich-profiles":
            path = "built-in (Keybase + Bluesky + GitHub + Mastodon + GitLab)"
        elif tid == "public-records":
            path = "built-in (FEC + NPI + SEC + ORCID + PubMed + Crossref + Wikipedia)"
        elif tid == "domain-intel":
            path = "built-in (DoH MX/DMARC/BIMI + RDAP + WebFinger)"
        else:
            path = shutil.which(tid)
        item = {
            "id": tid,
            "name": tdef.name,
            "purpose": tdef.purpose,
            "seeds": tdef.seeds,
            "path": path,
            "installed": bool(path),
        }
        if path:
            installed[tid] = item
        else:
            missing.append(item)
    return {"tools": {**installed, **{m["id"]: m for m in missing}}, "installed_count": len(installed), "total_count": len(TOOL_DEFS)}


@dataclass
class ToolRunState:
    tool_id: str
    status: str = "idle"  # idle | queued | running | completed | failed | stopped
    started_at: Optional[float] = None
    finished_at: Optional[float] = None
    exit_code: Optional[int] = None
    command: str = ""
    logs: List[str] = field(default_factory=list)
    artifact_path: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        if self.started_at:
            end = self.finished_at or time.time()
            d["elapsed_sec"] = round(end - self.started_at, 2)
        else:
            d["elapsed_sec"] = 0.0
        return d


class ScanManager:
    def __init__(self) -> None:
        self.runs: Dict[str, Dict[str, Any]] = {}
        self.processes: Dict[str, asyncio.subprocess.Process] = {}
        self.subscribers: List[asyncio.Queue] = []
        self._load_existing_sessions()

    def _load_existing_sessions(self) -> None:
        for sf in RUNS_DIR.glob("*/session.json"):
            try:
                data = json.loads(sf.read_text(encoding="utf-8", errors="replace"))
                sid = data.get("session_id")
                if sid:
                    tools_dict = data.setdefault("tools", {})
                    for tid in TOOL_DEFS:
                        if tid not in tools_dict:
                            tools_dict[tid] = ToolRunState(tool_id=tid).to_dict()
                    self.runs[sid] = data
            except Exception:
                pass

    def save_session(self, session_id: str) -> None:
        session = self.runs.get(session_id)
        if not session:
            return
        try:
            sf = Path(session["dir"]) / "session.json"
            sf.write_text(json.dumps(session, indent=2), encoding="utf-8")
        except Exception:
            pass

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=500)
        self.subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        if q in self.subscribers:
            self.subscribers.remove(q)

    async def emit(self, event: str, payload: Dict[str, Any]) -> None:
        msg = {"event": event, "data": payload, "ts": time.time()}
        for q in list(self.subscribers):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                pass

    def create_session(
        self,
        seed_type: str = "",
        seed_value: str = "",
        seeds: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        clean_seeds: Dict[str, str] = {}
        if seeds:
            for k, v in seeds.items():
                val = (v or "").strip()
                if val:
                    clean_seeds[k] = val.lstrip("@") if k == "username" else val
        if seed_type and seed_value.strip() and seed_type not in clean_seeds:
            val = seed_value.strip()
            clean_seeds[seed_type] = val.lstrip("@") if seed_type == "username" else val

        primary_candidates = [k for k in ("email", "username", "full_name", "phone", "url", "image") if k in clean_seeds]
        primary_type = primary_candidates[0] if primary_candidates else next(iter(clean_seeds), seed_type or "username")
        primary_val = clean_seeds.get(primary_type, seed_value)

        session_id = uuid.uuid4().hex[:10]
        session_dir = RUNS_DIR / session_id
        session_dir.mkdir(parents=True, exist_ok=True)
        tools_state = {
            tid: ToolRunState(tool_id=tid).to_dict()
            for tid in TOOL_DEFS
        }
        session = {
            "session_id": session_id,
            "seed_type": primary_type,
            "seed_value": primary_val,
            "seeds": clean_seeds,
            "created_at": time.time(),
            "dir": str(session_dir),
            "tools": tools_state,
            "report": None,
        }
        self.runs[session_id] = session
        self.save_session(session_id)
        return session

    def get_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        return self.runs.get(session_id)

    def _build_command(
        self, tool_id: str, seed_type: str, seed_value: str, session_dir: Path
    ) -> tuple[List[str], Optional[Path]]:
        exe = shutil.which(tool_id)
        if not exe:
            raise FileNotFoundError(f"Tool '{tool_id}' not found on PATH")

        # Handle .cmd shims on Windows via cmd /c or direct executable
        if tool_id == "user-scanner":
            out = session_dir / "user-scanner.json"
            flag = "-e" if seed_type == "email" else "-u"
            return [exe, flag, seed_value, "-f", "json", "-o", str(out), "-t", "10"], out

        if tool_id == "holehe":
            return [exe, seed_value, "--only-used", "--no-color", "--no-clear", "-NP", "-C"], session_dir

        if tool_id == "ghunt":
            out = session_dir / "ghunt.json"
            return [exe, "email", seed_value, "--json", str(out)], out

        if tool_id == "maigret":
            out_dir = session_dir / "maigret"
            out_dir.mkdir(exist_ok=True)
            return [
                exe,
                seed_value,
                "-J",
                "simple",
                "--no-recursion",
                "--timeout",
                "10",
                "--no-progressbar",
                "--no-color",
                "--folderoutput",
                str(out_dir),
            ], out_dir

        if tool_id == "social-analyzer":
            return [exe, "--username", seed_value, "--metadata", "--output", "json", "--top", "75"], None

        if tool_id == "waybackpy":
            url = seed_value if seed_value.startswith(("http://", "https://")) else f"https://{seed_value}"
            return [exe, "--url", url, "--oldest"], None

        if tool_id == "exiftool":
            return [exe, "-j", seed_value], None

        if tool_id == "phoneinfoga":
            return [exe, "scan", "-n", seed_value], None

        if tool_id == "sherlock":
            out = session_dir / "sherlock.txt"
            return [exe, seed_value, "--local", "--timeout", "10", "--print-found", "--no-color", "--output", str(out)], out

        if tool_id == "yt-dlp":
            url = seed_value if seed_value.startswith(("http://", "https://")) else f"https://{seed_value}"
            return [exe, "--dump-json", "--skip-download", "--no-warnings", "--playlist-items", "1", url], None

        if tool_id == "instaloader":
            out_dir = session_dir / "instaloader"
            out_dir.mkdir(exist_ok=True)
            return [
                exe,
                "--no-pictures",
                "--no-videos",
                "--no-video-thumbnails",
                "--no-captions",
                "--no-compress-json",
                "--dirname-pattern",
                str(out_dir),
                "--",
                seed_value,
            ], out_dir

        if tool_id == "ignorant":
            digits = re.sub(r"\D", "", seed_value)
            if len(digits) > 10:
                cc = f"+{digits[:-10]}"
                num = digits[-10:]
            else:
                cc = "+1"
                num = digits
            return [exe, cc, num, "--only-used", "--no-color", "--no-clear", "-T", "10"], None

        if tool_id == "socialscan":
            out = session_dir / "socialscan.json"
            return [exe, seed_value, "--show-urls", "--json", str(out)], out

        raise ValueError(f"Unknown tool: {tool_id}")

    async def run_tool(self, session_id: str, tool_id: str, timeout: Optional[int] = None) -> Dict[str, Any]:
        session = self.runs.get(session_id)
        if not session:
            raise KeyError("Session not found")

        tdef = TOOL_DEFS.get(tool_id)
        if not tdef:
            raise KeyError(f"Unknown tool: {tool_id}")

        if tool_id not in session["tools"]:
            session["tools"][tool_id] = ToolRunState(tool_id=tool_id).to_dict()
        state = session["tools"][tool_id]
        if state["status"] == "running":
            return state

        session_dir = Path(session["dir"])
        seeds_map = session.get("seeds") or {session["seed_type"]: session["seed_value"]}
        matched_type = next((st for st in tdef.seeds if st in seeds_map), session["seed_type"])
        seed_type = matched_type
        seed_value = seeds_map.get(matched_type, session["seed_value"])
        if seed_type == "username":
            seed_value = seed_value.lstrip("@")

        state["status"] = "running"
        state["started_at"] = time.time()
        state["finished_at"] = None
        state["exit_code"] = None
        state["error"] = None
        state["logs"] = []

        if tool_id == "phone-recon":
            await self.emit("tool_update", {"session_id": session_id, "tool": state})
            try:
                import phonenumbers
                from phonenumbers import carrier as pn_carrier, geocoder as pn_geo, timezone as pn_tz, PhoneNumberType

                parsed = phonenumbers.parse(seed_value, "US")
                type_names = {
                    PhoneNumberType.MOBILE: "MOBILE",
                    PhoneNumberType.FIXED_LINE: "FIXED_LINE",
                    PhoneNumberType.FIXED_LINE_OR_MOBILE: "FIXED_LINE_OR_MOBILE",
                    PhoneNumberType.VOIP: "VOIP",
                    PhoneNumberType.TOLL_FREE: "TOLL_FREE",
                    PhoneNumberType.PERSONAL_NUMBER: "PERSONAL_NUMBER",
                }
                ntype = type_names.get(phonenumbers.number_type(parsed), "UNKNOWN")
                e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
                digits = re.sub(r"\D", "", e164)
                info = {
                    "valid": phonenumbers.is_valid_number(parsed),
                    "possible": phonenumbers.is_possible_number(parsed),
                    "e164": e164,
                    "international": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                    "national": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.NATIONAL),
                    "region_code": phonenumbers.region_code_for_number(parsed),
                    "location": pn_geo.description_for_number(parsed, "en") or "Unknown",
                    "carrier": pn_carrier.name_for_number(parsed, "en") or "Unknown",
                    "line_type": ntype,
                    "timezones": list(pn_tz.time_zones_for_number(parsed)),
                    "whatsapp_url": f"https://wa.me/{digits}",
                    "telegram_url": f"https://t.me/+{digits}",
                }
                out_file = session_dir / "phone-recon.json"
                out_file.write_text(json.dumps(info, indent=2), encoding="utf-8")
                state["artifact_path"] = str(out_file)
                for k, v in info.items():
                    line = f"{k}: {v}"
                    state["logs"].append(line)
                    await self.emit("tool_log", {"session_id": session_id, "tool_id": tool_id, "line": line})
                state["status"] = "completed"
                state["exit_code"] = 0
            except Exception as exc:
                state["status"] = "failed"
                state["error"] = str(exc)
                state["logs"].append(f"[ERROR] {exc}")
            state["finished_at"] = time.time()
            self.save_session(session_id)
            await self.emit("tool_update", {"session_id": session_id, "tool": state})
            return state

        if tool_id in ("breach-exposure", "web-people-search", "pgp-keyservers", "rich-profiles", "public-records", "domain-intel"):
            await self.emit("tool_update", {"session_id": session_id, "tool": state})
            try:
                from osint_connectors import (
                    infer_name_from_email,
                    run_breach_darkweb,
                    run_domain_intel,
                    run_pgp_keyservers,
                    run_public_records,
                    run_rich_profiles,
                    run_web_people_search,
                )

                async def _connector_log(line: str) -> None:
                    state["logs"].append(line)
                    if len(state["logs"]) > 600:
                        state["logs"] = state["logs"][-600:]
                    await self.emit("tool_log", {"session_id": session_id, "tool_id": tool_id, "line": line})

                if tool_id == "breach-exposure":
                    target_email = seeds_map.get("email", "")
                    target_user = (seeds_map.get("username") or "").lstrip("@")
                    if not target_email and not target_user:
                        if seed_type == "email":
                            target_email = seed_value
                        elif seed_type == "username":
                            target_user = seed_value.lstrip("@")
                    result_obj = await run_breach_darkweb(
                        email=target_email,
                        username=target_user,
                        log_cb=_connector_log,
                    )
                    out_file = session_dir / "breach-exposure.json"
                elif tool_id == "web-people-search":
                    target_email = seeds_map.get("email", "")
                    target_name = seeds_map.get("full_name", "")
                    if not target_name and target_email:
                        target_name = infer_name_from_email(target_email)
                    target_loc = seeds_map.get("location", "")
                    result_obj = await run_web_people_search(
                        full_name=target_name,
                        location=target_loc,
                        email=target_email,
                        log_cb=_connector_log,
                    )
                    out_file = session_dir / "web-people-search.json"
                elif tool_id == "pgp-keyservers":
                    target_email = seeds_map.get("email", seed_value)
                    result_obj = await run_pgp_keyservers(target_email, log_cb=_connector_log)
                    out_file = session_dir / "pgp-keyservers.json"
                elif tool_id == "rich-profiles":
                    target_user = (seeds_map.get("username") or "").lstrip("@")
                    target_email = seeds_map.get("email", "")
                    result_obj = await run_rich_profiles(target_user, email=target_email, log_cb=_connector_log)
                    out_file = session_dir / "rich-profiles.json"
                elif tool_id == "domain-intel":
                    target_email = seeds_map.get("email", "")
                    target_url = seeds_map.get("url", "")
                    if not target_email and not target_url:
                        if seed_type == "email":
                            target_email = seed_value
                        elif seed_type == "url":
                            target_url = seed_value
                    result_obj = await run_domain_intel(email=target_email, url=target_url, log_cb=_connector_log)
                    out_file = session_dir / "domain-intel.json"
                else:
                    target_email = seeds_map.get("email", "")
                    target_name = seeds_map.get("full_name", "")
                    if not target_name and target_email:
                        target_name = infer_name_from_email(target_email)
                    if not target_name:
                        target_name = seed_value
                    target_loc = seeds_map.get("location", "")
                    result_obj = await run_public_records(target_name, location=target_loc, log_cb=_connector_log)
                    out_file = session_dir / "public-records.json"

                out_file.write_text(json.dumps(result_obj, indent=2), encoding="utf-8")
                state["artifact_path"] = str(out_file)
                state["status"] = "completed"
                state["exit_code"] = 0
            except Exception as exc:
                state["status"] = "failed"
                state["error"] = str(exc)
                state["logs"].append(f"[ERROR] {exc}")
            try:
                log_file = session_dir / f"{tool_id}.log"
                log_file.write_text("\n".join(state["logs"]), encoding="utf-8")
            except Exception:
                pass
            state["finished_at"] = time.time()
            self.save_session(session_id)
            await self.emit("tool_update", {"session_id": session_id, "tool": state})
            return state

        try:
            cmd, artifact = self._build_command(tool_id, seed_type, seed_value, session_dir)
            if os.name == "nt" and cmd[0].lower().endswith((".cmd", ".bat")):
                cmd = ["cmd.exe", "/c", *cmd]
            state["command"] = " ".join(cmd)
            state["artifact_path"] = str(artifact) if artifact else None
            state["logs"].append(f"[START] {state['command']}")
        except Exception as exc:
            state["status"] = "failed"
            state["finished_at"] = time.time()
            state["error"] = str(exc)
            state["logs"].append(f"[ERROR] {exc}")
            await self.emit("tool_update", {"session_id": session_id, "tool": state})
            return state

        await self.emit("tool_update", {"session_id": session_id, "tool": state})

        proc_key = f"{session_id}:{tool_id}"
        max_timeout = timeout or tdef.default_timeout

        try:
            env = os.environ.copy()
            env["PYTHONIOENCODING"] = "utf-8"
            env["PYTHONUTF8"] = "1"
            env["PYTHONUNBUFFERED"] = "1"
            env["PYTHONWARNINGS"] = "ignore"
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(session_dir),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
                env=env,
            )
            self.processes[proc_key] = proc

            async def read_stream():
                assert proc.stdout is not None
                buf = ""
                while True:
                    chunk = await proc.stdout.read(512)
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
                        if line:
                            state["logs"].append(line)
                            if len(state["logs"]) > 600:
                                state["logs"] = state["logs"][-600:]
                            await self.emit(
                                "tool_log",
                                {"session_id": session_id, "tool_id": tool_id, "line": line},
                            )
                if buf.strip():
                    line = buf.strip()
                    state["logs"].append(line)
                    await self.emit(
                        "tool_log",
                        {"session_id": session_id, "tool_id": tool_id, "line": line},
                    )

            await asyncio.wait_for(read_stream(), timeout=max_timeout)
            rc = await proc.wait()
            state["exit_code"] = rc
            state["finished_at"] = time.time()
            if state["status"] == "stopped":
                pass
            elif rc == 0:
                state["status"] = "completed"
            elif tool_id == "holehe" and list(session_dir.glob("holehe_*.csv")):
                state["status"] = "completed"
            elif tool_id == "instaloader" and any("Stored ID " in l for l in state["logs"]):
                state["status"] = "completed"
            elif tool_id == "ghunt" and any("GHuntInvalidSession" in l for l in state["logs"]):
                state["status"] = "failed"
                state["error"] = "Run 'ghunt login' once in a terminal to authenticate"
            elif tool_id == "ghunt" and any("target wasn't found" in l.lower() for l in state["logs"]):
                state["status"] = "completed"
                state["error"] = None
            elif tool_id == "waybackpy" and any("ConnectionError" in l or "ConnectionResetError" in l for l in state["logs"]):
                # Fallback to Archive.org Availability API if CDX endpoint resets connection
                try:
                    import urllib.parse
                    import httpx

                    target_u = seed_value if seed_value.startswith(("http://", "https://")) else f"https://{seed_value}"
                    async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
                        av = await client.get(
                            f"https://archive.org/wayback/available?url={urllib.parse.quote(target_u, safe='')}",
                            headers={"User-Agent": "Mozilla/5.0 people-osint-console/1.0"},
                        )
                        if av.status_code == 200:
                            closest = (av.json().get("archived_snapshots") or {}).get("closest") or {}
                            snap_url = closest.get("url")
                            if snap_url:
                                state["logs"].append(f"[FALLBACK] Archive.org Availability API -> {snap_url}")
                                await self.emit("tool_log", {"session_id": session_id, "tool_id": tool_id, "line": snap_url})
                                state["logs"].append(snap_url)
                                state["status"] = "completed"
                                state["error"] = None
                            else:
                                state["logs"].append("[FALLBACK] No archived snapshots found on Archive.org.")
                                state["status"] = "completed"
                                state["error"] = None
                        else:
                            state["status"] = "failed"
                            state["error"] = "web.archive.org reset connection (rate-limited); retry later"
                except Exception:
                    state["status"] = "failed"
                    state["error"] = "web.archive.org reset connection (rate-limited); retry later"
            else:
                state["status"] = "failed"
                state["error"] = f"Exited with code {rc}"

        except asyncio.TimeoutError:
            proc = self.processes.get(proc_key)
            if proc and proc.returncode is None:
                proc.kill()
            state["status"] = "failed"
            state["finished_at"] = time.time()
            state["error"] = f"Timed out after {max_timeout}s"
            state["logs"].append(f"[TIMEOUT] Killed after {max_timeout}s")
        except Exception as exc:
            state["status"] = "failed"
            state["finished_at"] = time.time()
            state["error"] = str(exc)
            state["logs"].append(f"[ERROR] {exc}")
        finally:
            self.processes.pop(proc_key, None)

        # Save raw log to disk
        log_file = session_dir / f"{tool_id}.log"
        log_file.write_text("\n".join(state["logs"]), encoding="utf-8")
        self.save_session(session_id)
        await self.emit("tool_update", {"session_id": session_id, "tool": state})
        return state

    async def stop_tool(self, session_id: str, tool_id: str) -> bool:
        proc_key = f"{session_id}:{tool_id}"
        proc = self.processes.get(proc_key)
        session = self.runs.get(session_id)
        if not session or tool_id not in session["tools"]:
            return False
        if tool_id not in session["tools"]:
            session["tools"][tool_id] = ToolRunState(tool_id=tool_id).to_dict()
        state = session["tools"][tool_id]
        if proc and proc.returncode is None:
            state["status"] = "stopped"
            state["finished_at"] = time.time()
            state["logs"].append("[STOPPED] Terminated by operator")
            proc.kill()
            await self.emit("tool_update", {"session_id": session_id, "tool": state})
            return True
        return False

    async def run_applicable(self, session_id: str) -> None:
        session = self.runs.get(session_id)
        if not session:
            return
        seeds_map = session.get("seeds") or {session["seed_type"]: session["seed_value"]}
        effective_seed_types = set(seeds_map.keys())
        if "full_name" not in effective_seed_types and seeds_map.get("email"):
            try:
                from osint_connectors import infer_name_from_email

                if infer_name_from_email(seeds_map["email"]):
                    effective_seed_types.add("full_name")
            except Exception:
                pass
        status_info = check_tools_status()["tools"]
        applicable = [
            tid
            for tid, tdef in TOOL_DEFS.items()
            if any(st in effective_seed_types for st in tdef.seeds) and status_info[tid]["installed"]
        ]
        for tid in applicable:
            session["tools"][tid]["status"] = "queued"
            await self.emit("tool_update", {"session_id": session_id, "tool": session["tools"][tid]})

        # Run heavy scanners concurrently (max 3), then run ghunt sequentially to avoid Google TLS contention
        parallel_tools = [tid for tid in applicable if tid != "ghunt"]
        sem = asyncio.Semaphore(3)

        async def _guarded(tid: str):
            async with sem:
                await self.run_tool(session_id, tid)

        await asyncio.gather(*[_guarded(tid) for tid in parallel_tools])

        if "ghunt" in applicable:
            res = await self.run_tool(session_id, "ghunt")
            if res.get("status") == "failed" and any("ConnectError" in l for l in res.get("logs", [])):
                await asyncio.sleep(1.5)
                await self.run_tool(session_id, "ghunt")

        await self.emit("batch_complete", {"session_id": session_id, "tools": applicable})
