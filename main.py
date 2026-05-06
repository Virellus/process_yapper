from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import time
import uuid
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import (Cookie, Depends, FastAPI, Form, HTTPException,
                     Request, WebSocket, WebSocketDisconnect)
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles

from proc.killer import kill_chain, kill_subtree, kill_target
from proc.reader import ProcessReader
from proc.scorer import enrich_parent_child, score

# ── Config ────────────────────────────────────────────────────────────────────
CONFIG_FILE = Path("config.json")
DEFAULT_CONFIG = {
    "username": "admin",
    "password_hash": hashlib.sha256(b"admin").hexdigest(),
    "host": "0.0.0.0",
    "port": 8000,
    "refresh_interval": 2,
}


def load_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            return json.loads(CONFIG_FILE.read_text())
        except Exception:
            pass
    CONFIG_FILE.write_text(json.dumps(DEFAULT_CONFIG, indent=2))
    return dict(DEFAULT_CONFIG)


def save_config(cfg: dict) -> None:
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2))


config = load_config()

# ── Auth ──────────────────────────────────────────────────────────────────────
sessions: dict[str, str] = {}


def hash_password(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def create_session(username: str) -> str:
    token = secrets.token_hex(32)
    sessions[token] = username
    return token


def get_session(session: Optional[str] = Cookie(default=None)) -> Optional[str]:
    if session and session in sessions:
        return sessions[session]
    return None


def require_auth(user: Optional[str] = Depends(get_session)) -> str:
    if not user:
        raise HTTPException(status_code=401, detail="Not authenticated")
    return user


# ── Event + audit stores ──────────────────────────────────────────────────────
_events:    deque[dict] = deque(maxlen=500)   # live feed events
_audit_log: list[dict]  = []                  # kill audit entries
_prev_pids: set[int]    = set()               # for new/exit detection


def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _ts_full() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _push_event(kind: str, pid: int, name: str, user: str,
                detail: str, score: int = 0) -> dict:
    ev = {
        "kind":   kind,
        "pid":    pid,
        "name":   name,
        "user":   user,
        "detail": detail,
        "score":  score,
        "ts":     _ts(),
        "ts_full": _ts_full(),
    }
    _events.appendleft(ev)
    return ev


# ── Process cache ─────────────────────────────────────────────────────────────
reader = ProcessReader()
_process_cache: dict = {}
_cache_lock = asyncio.Lock()
_ws_clients: list[WebSocket] = []


async def _refresh_loop() -> None:
    global _prev_pids
    while True:
        try:
            procs = reader.read_all()
            for node in procs.values():
                node.score, node.flags = score(node)
            enrich_parent_child(procs)

            cur_pids  = set(procs.keys())
            new_pids  = cur_pids - _prev_pids
            dead_pids = _prev_pids - cur_pids

            tick_events: list[dict] = []

            for pid in new_pids:
                n = procs[pid]
                ev = _push_event(
                    "spawn", pid, n.name, n.user,
                    f"New process spawned — exe: {n.exe or '?'}  cwd: {n.cwd or '?'}",
                    n.score,
                )
                tick_events.append(ev)

            for pid in dead_pids:
                ev = _push_event("exit", pid, f"PID {pid}", "—",
                                 "Process exited / killed")
                tick_events.append(ev)

            # Flag newly flagged processes that weren't flagged before
            prev_procs = _process_cache.get("procs", {})
            for pid, node in procs.items():
                if node.score >= 15 and pid not in new_pids:
                    prev = prev_procs.get(pid)
                    if prev and prev.score < 15 <= node.score:
                        ev = _push_event(
                            "flag", pid, node.name, node.user,
                            f"Score rose to {node.score} — {', '.join(f['id'] for f in node.flags[:3])}",
                            node.score,
                        )
                        tick_events.append(ev)

            _prev_pids = cur_pids

            nodes = [n.slim() for n in procs.values()]
            links = [
                {"source": n.pid, "target": child}
                for n in procs.values()
                for child in n.children
                if child in procs
            ]

            msg = json.dumps({
                "nodes":      nodes,
                "links":      links,
                "new_pids":   list(new_pids),
                "dead_pids":  list(dead_pids),
                "events":     tick_events,
                "ts":         time.time(),
            })

            async with _cache_lock:
                _process_cache["procs"] = procs
                _process_cache["graph"] = {
                    "nodes": nodes, "links": links,
                    "new_pids": list(new_pids),
                    "dead_pids": list(dead_pids),
                    "events": [],
                    "ts": time.time(),
                }

            if _ws_clients:
                dead_ws = []
                for ws in _ws_clients:
                    try:
                        await ws.send_text(msg)
                    except Exception:
                        dead_ws.append(ws)
                for ws in dead_ws:
                    _ws_clients.remove(ws)

        except Exception:
            pass

        await asyncio.sleep(config.get("refresh_interval", 2))


# ── App ───────────────────────────────────────────────────────────────────────
app = FastAPI(title="Process Yapper")
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.on_event("startup")
async def startup() -> None:
    asyncio.create_task(_refresh_loop())


# ── Auth routes ───────────────────────────────────────────────────────────────
@app.get("/login", response_class=HTMLResponse)
async def login_page():
    return FileResponse("static/login.html")


@app.post("/auth/login")
async def do_login(username: str = Form(...), password: str = Form(...)):
    cfg = load_config()
    if username == cfg["username"] and hash_password(password) == cfg["password_hash"]:
        token = create_session(username)
        resp = RedirectResponse(url="/", status_code=302)
        resp.set_cookie("session", token, httponly=True, samesite="lax")
        return resp
    return RedirectResponse(url="/login?error=1", status_code=302)


@app.post("/auth/logout")
async def do_logout(session: Optional[str] = Cookie(default=None)):
    if session and session in sessions:
        del sessions[session]
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie("session")
    return resp


# ── Pages ─────────────────────────────────────────────────────────────────────
@app.get("/", response_class=HTMLResponse)
async def index(session: Optional[str] = Cookie(default=None)):
    if not session or session not in sessions:
        return RedirectResponse(url="/login", status_code=302)
    return FileResponse("static/index.html")


@app.get("/settings", response_class=HTMLResponse)
async def settings_page(session: Optional[str] = Cookie(default=None)):
    if not session or session not in sessions:
        return RedirectResponse(url="/login", status_code=302)
    return FileResponse("static/settings.html")


@app.get("/log", response_class=HTMLResponse)
async def audit_page(session: Optional[str] = Cookie(default=None)):
    if not session or session not in sessions:
        return RedirectResponse(url="/login", status_code=302)
    return FileResponse("static/audit.html")


# ── API ───────────────────────────────────────────────────────────────────────
@app.get("/api/processes")
async def get_processes(user: str = Depends(require_auth)):
    async with _cache_lock:
        if "graph" not in _process_cache:
            return {"nodes": [], "links": [], "ts": 0}
        return _process_cache["graph"]


@app.get("/api/process/{pid}")
async def get_process(pid: int, user: str = Depends(require_auth)):
    async with _cache_lock:
        procs = _process_cache.get("procs", {})
    if pid not in procs:
        raise HTTPException(status_code=404, detail="Process not found")
    node = procs[pid]
    d = node.detail()
    d["ancestry"] = reader.ancestry(pid, procs)
    return d


@app.get("/api/process/{pid}/subtree")
async def get_subtree(pid: int, user: str = Depends(require_auth)):
    async with _cache_lock:
        procs = _process_cache.get("procs", {})
    pids = reader.subtree_pids(pid, procs)
    return {"pid": pid, "subtree_pids": pids, "count": len(pids)}


@app.post("/api/process/{pid}/kill")
async def kill_process_endpoint(pid: int, request: Request,
                                user: str = Depends(require_auth)):
    body = await request.json()
    scope  = body.get("scope", "target")
    sig    = body.get("signal", "SIGKILL")
    note   = body.get("note", "")

    async with _cache_lock:
        procs = _process_cache.get("procs", {})

    proc_name = procs[pid].name if pid in procs else f"PID {pid}"
    proc_user = procs[pid].user if pid in procs else "?"

    if scope == "target":
        results = kill_target(pid, sig)
    elif scope == "subtree":
        results = kill_subtree(pid, procs, sig)
    elif scope == "chain":
        results = kill_chain(pid, procs, sig)
    else:
        raise HTTPException(status_code=400, detail=f"Unknown scope: {scope}")

    killed = [r for r in results if r["ok"]]
    failed = [r for r in results if not r["ok"]]

    # Audit log entry
    entry = {
        "ts":         _ts_full(),
        "operator":   user,
        "pid":        pid,
        "name":       proc_name,
        "proc_user":  proc_user,
        "signal":     sig,
        "scope":      scope,
        "killed":     len(killed),
        "failed":     len(failed),
        "killed_pids": [r["pid"] for r in killed],
        "note":       note,
    }
    _audit_log.append(entry)

    # Push kill event to live feed
    _push_event(
        "kill", pid, proc_name, proc_user,
        f"Killed by {user} — {sig} scope={scope} ({len(killed)} processes)",
        0,
    )

    return {"scope": scope, "signal": sig, "results": results}


@app.get("/api/search")
async def search(q: str, user: str = Depends(require_auth)):
    async with _cache_lock:
        procs = _process_cache.get("procs", {})
    q_lower = q.lower().strip()
    results = [
        n.slim() for n in procs.values()
        if (q_lower in n.name.lower() or q_lower in n.cmdline.lower() or
            q_lower in n.user.lower() or q_lower in n.exe.lower() or
            str(n.pid) == q_lower)
    ]
    return {"query": q, "results": results, "count": len(results)}


@app.get("/api/events")
async def get_events(limit: int = 200, user: str = Depends(require_auth)):
    return {"events": list(_events)[:limit]}


@app.get("/api/audit")
async def get_audit(user: str = Depends(require_auth)):
    return {"entries": list(reversed(_audit_log))}


@app.get("/api/config")
async def get_config_api(user: str = Depends(require_auth)):
    cfg = load_config()
    return {
        "username":        cfg["username"],
        "host":            cfg["host"],
        "port":            cfg["port"],
        "refresh_interval": cfg["refresh_interval"],
    }


@app.post("/api/config")
async def update_config(request: Request, user: str = Depends(require_auth)):
    body = await request.json()
    cfg  = load_config()

    if "refresh_interval" in body:
        cfg["refresh_interval"] = max(1, min(30, int(body["refresh_interval"])))
        config["refresh_interval"] = cfg["refresh_interval"]

    if "new_password" in body and body["new_password"]:
        old_hash = hash_password(body.get("current_password", ""))
        if old_hash != cfg["password_hash"]:
            raise HTTPException(status_code=403, detail="Current password incorrect")
        cfg["password_hash"] = hash_password(body["new_password"])

    if "username" in body and body["username"]:
        cfg["username"] = body["username"]

    save_config(cfg)
    return {"ok": True, "message": "Settings saved"}


# ── WebSocket ─────────────────────────────────────────────────────────────────
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket,
                             session: Optional[str] = Cookie(default=None)):
    if not session or session not in sessions:
        await ws.close(code=4001)
        return
    await ws.accept()
    _ws_clients.append(ws)

    async with _cache_lock:
        if "graph" in _process_cache:
            await ws.send_text(json.dumps(_process_cache["graph"]))

    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        if ws in _ws_clients:
            _ws_clients.remove(ws)


if __name__ == "__main__":
    import uvicorn
    cfg = load_config()
    uvicorn.run("main:app", host=cfg["host"], port=cfg["port"], reload=False)
