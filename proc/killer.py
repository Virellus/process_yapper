from __future__ import annotations

import os
import signal as _signal

SAFE_ANCESTORS = {1, 2}  # systemd, kthreadd — never kill these

SIG_MAP = {
    "SIGTERM": _signal.SIGTERM,
    "SIGKILL": _signal.SIGKILL,
    "SIGSTOP": _signal.SIGSTOP,
    "SIGCONT": _signal.SIGCONT,
    "SIGHUP":  _signal.SIGHUP,
}


def _send(pid: int, sig: _signal.Signals) -> dict:
    if pid in SAFE_ANCESTORS:
        return {"pid": pid, "ok": False, "error": "Refusing to kill protected PID"}
    try:
        os.kill(pid, sig)
        return {"pid": pid, "ok": True}
    except ProcessLookupError:
        return {"pid": pid, "ok": False, "error": "Process not found"}
    except PermissionError:
        return {"pid": pid, "ok": False, "error": "Permission denied"}
    except Exception as e:
        return {"pid": pid, "ok": False, "error": str(e)}


def kill_target(pid: int, sig_name: str = "SIGKILL") -> list[dict]:
    sig = SIG_MAP.get(sig_name, _signal.SIGKILL)
    return [_send(pid, sig)]


def kill_subtree(pid: int, processes: dict, sig_name: str = "SIGKILL") -> list[dict]:
    sig = SIG_MAP.get(sig_name, _signal.SIGKILL)
    results: list[dict] = []

    def _walk(p: int, seen: set) -> None:
        if p in seen or p in SAFE_ANCESTORS:
            return
        seen.add(p)
        if p in processes:
            for child in list(processes[p].children):
                _walk(child, seen)
        results.append(_send(p, sig))

    _walk(pid, set())
    return results


def kill_chain(pid: int, processes: dict, sig_name: str = "SIGKILL") -> list[dict]:
    """Kill from target up through ancestors, stopping before safe anchors."""
    sig = SIG_MAP.get(sig_name, _signal.SIGKILL)
    results: list[dict] = []

    # Collect ancestry (excluding safe anchors)
    chain: list[int] = []
    current = pid
    seen: set[int] = set()
    while current in processes and current not in seen and current not in SAFE_ANCESTORS:
        seen.add(current)
        chain.append(current)
        current = processes[current].ppid

    # Also collect all descendants of each ancestor in the chain
    all_pids: set[int] = set()
    for p in chain:
        all_pids.add(p)
        # add subtree
        queue = list(processes[p].children) if p in processes else []
        sub_seen: set[int] = set()
        while queue:
            cp = queue.pop()
            if cp in sub_seen or cp in SAFE_ANCESTORS:
                continue
            sub_seen.add(cp)
            all_pids.add(cp)
            if cp in processes:
                queue.extend(processes[cp].children)

    for p in all_pids:
        results.append(_send(p, sig))

    return results
