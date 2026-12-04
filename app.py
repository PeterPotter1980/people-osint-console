import argparse
import asyncio
import json
import os
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Dict, Optional

import uvicorn
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from analyzer import generate_report
from installer import get_missing_external_tools, install_missing_prerequisites
from tools_runner import BASE_WRITABLE_DIR, RUNS_DIR, TOOL_DEFS, ScanManager, check_tools_status

BUNDLE_DIR = Path(getattr(sys, "_MEIPASS", Path(__file__).parent))
STATIC_DIR = BUNDLE_DIR / "static"
UPLOADS_DIR = BASE_WRITABLE_DIR / "uploads"
UPLOADS_DIR.mkdir(exist_ok=True)

app = FastAPI(title="People OSINT Console", version="1.0.0")
manager = ScanManager()
_setup_installing = False
_setup_task: Optional[asyncio.Task] = None


class SessionCreateRequest(BaseModel):
    seed_type: Optional[str] = None  # email | username | phone | url | image | full_name | location
    seed_value: Optional[str] = None
    seeds: Optional[Dict[str, str]] = None


class AnalyzeRequest(BaseModel):
    provider: str = "builtin"  # builtin | ollama | openrouter | openai | anthropic | gemini
    model: Optional[str] = None
    api_key: Optional[str] = None
    base_url: Optional[str] = None
    gemini_api_key: Optional[str] = None


@app.get("/")
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/tools")
async def api_tools():
    return check_tools_status()


@app.get("/api/setup/status")
async def api_setup_status():
    status = check_tools_status()
    missing = get_missing_external_tools()
    return {
        "missing": missing,
        "installed_count": status["installed_count"],
        "total_count": status["total_count"],
        "installing": _setup_installing,
    }


async def _run_setup_install() -> None:
    global _setup_installing
    try:
        async def _log(line: str) -> None:
            await manager.emit("setup_log", {"line": line})

        result = await install_missing_prerequisites(_log)
    except Exception as exc:
        await manager.emit("setup_log", {"line": f"[ERROR] Installer failed: {exc}"})
        status = check_tools_status()
        missing = get_missing_external_tools()
        result = {
            "installed_now": [],
            "still_missing": missing,
            "missing": missing,
            "installed_count": status["installed_count"],
            "total_count": status["total_count"],
            "tools": status["tools"],
            "errors": [str(exc)],
        }
    finally:
        _setup_installing = False
    await manager.emit("setup_done", {"status": result})


@app.post("/api/setup/install")
async def api_setup_install():
    global _setup_installing, _setup_task
    if _setup_installing:
        return {"status": "already_running", "installing": True}
    _setup_installing = True
    _setup_task = asyncio.create_task(_run_setup_install())
    return {"status": "started", "installing": True}


@app.post("/api/upload")
async def api_upload(file: UploadFile = File(...)):
    safe_name = Path(file.filename or "upload.bin").name
    dest = UPLOADS_DIR / f"{int(time.time())}_{safe_name}"
    content = await file.read()
    dest.write_bytes(content)
    return {"path": str(dest), "filename": safe_name, "size": len(content)}


@app.get("/api/sessions")
async def api_list_sessions():
    items = sorted(manager.runs.values(), key=lambda s: s.get("created_at", 0), reverse=True)
    return [
        {
            "session_id": s["session_id"],
            "seed_type": s["seed_type"],
            "seed_value": s["seed_value"],
            "created_at": s.get("created_at", 0),
            "has_report": bool(s.get("report")),
        }
        for s in items[:30]
    ]


@app.post("/api/sessions")
async def api_create_session(req: SessionCreateRequest):
    valid_types = ("email", "username", "phone", "url", "image", "full_name", "location")
    clean_seeds: Dict[str, str] = {}
    if req.seeds:
        for k, v in req.seeds.items():
            if k in valid_types and v and v.strip():
                clean_seeds[k] = v.strip()
    if req.seed_type and req.seed_value and req.seed_value.strip():
        if req.seed_type not in valid_types:
            raise HTTPException(status_code=400, detail="Invalid seed_type")
        clean_seeds.setdefault(req.seed_type, req.seed_value.strip())
    if not clean_seeds:
        raise HTTPException(status_code=400, detail="Provide at least one target seed")
    session = manager.create_session(seeds=clean_seeds)
    return session


@app.get("/api/sessions/{session_id}")
async def api_get_session(session_id: str):
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    return session


@app.post("/api/sessions/{session_id}/run-all")
async def api_run_all(session_id: str):
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    asyncio.create_task(manager.run_applicable(session_id))
    return {"status": "started", "session_id": session_id}


@app.post("/api/sessions/{session_id}/tools/{tool_id}/run")
async def api_run_tool(session_id: str, tool_id: str):
    if tool_id not in TOOL_DEFS:
        raise HTTPException(status_code=404, detail="Tool not found")
    if not manager.get_session(session_id):
        raise HTTPException(status_code=404, detail="Session not found")
    asyncio.create_task(manager.run_tool(session_id, tool_id))
    return {"status": "started", "session_id": session_id, "tool_id": tool_id}


@app.post("/api/sessions/{session_id}/tools/{tool_id}/stop")
async def api_stop_tool(session_id: str, tool_id: str):
    stopped = await manager.stop_tool(session_id, tool_id)
    return {"stopped": stopped}


@app.post("/api/sessions/{session_id}/analyze")
async def api_analyze(session_id: str, req: AnalyzeRequest = AnalyzeRequest()):
    session = manager.get_session(session_id)
    if not session:
        raise HTTPException(status_code=404, detail="Session not found")
    report = await generate_report(
        session,
        gemini_api_key=req.gemini_api_key,
        provider=req.provider,
        model=req.model,
        api_key=req.api_key,
        base_url=req.base_url,
    )
    manager.save_session(session_id)
    await manager.emit("report_ready", {"session_id": session_id, "report": report})
    return report


@app.get("/api/events")
async def api_events():
    q = manager.subscribe()

    async def event_stream():
        try:
            yield f"event: connected\ndata: {json.dumps({'ok': True})}\n\n"
            while True:
                try:
                    msg = await asyncio.wait_for(q.get(), timeout=15.0)
                    yield f"event: {msg['event']}\ndata: {json.dumps(msg['data'])}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            manager.unsubscribe(q)

    return StreamingResponse(event_stream(), media_type="text/event-stream")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def main():
    parser = argparse.ArgumentParser(description="People OSINT Web Console")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--install-deps", action="store_true", help="Install missing external prerequisite CLI tools and exit")
    args = parser.parse_args()

    if args.install_deps:
        async def _cli_log(line: str) -> None:
            print(line, flush=True)

        result = asyncio.run(install_missing_prerequisites(_cli_log))
        print(
            f"\nSetup complete: {result['installed_count']}/{result['total_count']} tools ready. "
            f"Installed now: {', '.join(result['installed_now']) or 'none'}. "
            f"Still missing: {', '.join(result['still_missing']) or 'none'}."
        )
        return

    url = f"http://{args.host}:{args.port}"
    if not args.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()

    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
