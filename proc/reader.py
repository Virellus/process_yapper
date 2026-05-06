from __future__ import annotations

import os
import pathlib
import pwd
import re
import time
from dataclasses import dataclass, field
from typing import Optional

CLOCK_TICKS = os.sysconf("SC_CLK_TCK")
PAGE_SIZE_KB = os.sysconf("SC_PAGE_SIZE") // 1024

TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
    "04": "FIN_WAIT1",   "05": "FIN_WAIT2", "06": "TIME_WAIT",
    "07": "CLOSE",       "08": "CLOSE_WAIT", "09": "LAST_ACK",
    "0A": "LISTEN",      "0B": "CLOSING",
}


def _hex_to_ip4(hex_str: str) -> str:
    try:
        addr, port = hex_str.split(":")
        ip = ".".join(str(int(addr[i:i+2], 16)) for i in [6, 4, 2, 0])
        return f"{ip}:{int(port, 16)}"
    except Exception:
        return hex_str


def _parse_net_table(path: str, proto: str) -> dict[int, dict]:
    """Return {inode: {local, remote, state, proto}}."""
    result: dict[int, dict] = {}
    try:
        lines = pathlib.Path(path).read_text().splitlines()[1:]
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            local = _hex_to_ip4(parts[1])
            remote = _hex_to_ip4(parts[2])
            state = TCP_STATES.get(parts[3].upper(), parts[3])
            inode = int(parts[9])
            result[inode] = {"local": local, "remote": remote,
                             "state": state, "proto": proto}
    except Exception:
        pass
    return result


@dataclass
class ProcessNode:
    pid: int
    ppid: int
    name: str
    cmdline: str
    exe: str
    cwd: str
    user: str
    uid: int
    status: str
    threads: int
    cpu_percent: float
    mem_rss_kb: int
    mem_vss_kb: int
    open_fds: int
    net_connections: list[dict]
    open_files: list[str]
    score: int
    flags: list[dict]
    start_time_epoch: float
    children: list[int] = field(default_factory=list)

    def slim(self) -> dict:
        return {
            "pid": self.pid, "ppid": self.ppid, "name": self.name,
            "user": self.user, "status": self.status,
            "cpu": round(self.cpu_percent, 1),
            "mem_mb": round(self.mem_rss_kb / 1024, 1),
            "score": self.score,
            "flag_ids": [f["id"] for f in self.flags],
            "exe": self.exe, "cwd": self.cwd,
            "has_net": bool(self.net_connections),
            "children": self.children,
        }

    def detail(self) -> dict:
        return {
            "pid": self.pid, "ppid": self.ppid, "name": self.name,
            "cmdline": self.cmdline, "exe": self.exe, "cwd": self.cwd,
            "user": self.user, "uid": self.uid, "status": self.status,
            "threads": self.threads,
            "cpu_percent": round(self.cpu_percent, 2),
            "mem_rss_kb": self.mem_rss_kb,
            "mem_rss_mb": round(self.mem_rss_kb / 1024, 1),
            "mem_vss_mb": round(self.mem_vss_kb / 1024, 1),
            "open_fds": self.open_fds,
            "net_connections": self.net_connections,
            "open_files": self.open_files[:30],
            "score": self.score, "flags": self.flags,
            "uptime_seconds": max(0, int(time.time() - self.start_time_epoch)),
            "children": self.children,
        }


class ProcessReader:
    def __init__(self) -> None:
        self._prev_cpu: dict[int, tuple[float, float]] = {}
        self._boot_time: float = self._get_boot_time()
        self._num_cpus: int = os.cpu_count() or 1

    def _get_boot_time(self) -> float:
        try:
            for line in pathlib.Path("/proc/stat").read_text().splitlines():
                if line.startswith("btime"):
                    return float(line.split()[1])
        except Exception:
            pass
        return time.time()

    def _get_net_inodes(self) -> dict[int, dict]:
        inodes: dict[int, dict] = {}
        inodes.update(_parse_net_table("/proc/net/tcp",  "tcp"))
        inodes.update(_parse_net_table("/proc/net/tcp6", "tcp6"))
        inodes.update(_parse_net_table("/proc/net/udp",  "udp"))
        inodes.update(_parse_net_table("/proc/net/udp6", "udp6"))
        return inodes

    def _uid_to_name(self, uid: int) -> str:
        try:
            return pwd.getpwuid(uid).pw_name
        except KeyError:
            return str(uid)

    def _read_status(self, pid: int) -> dict:
        result: dict = {}
        try:
            for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    result[k.strip()] = v.strip()
        except Exception:
            pass
        return result

    def _read_cmdline(self, pid: int) -> str:
        try:
            raw = pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()
            return raw.replace(b"\x00", b" ").decode(errors="replace").strip()
        except Exception:
            return ""

    def _read_exe(self, pid: int) -> str:
        try:
            return os.readlink(f"/proc/{pid}/exe")
        except Exception:
            return ""

    def _read_cwd(self, pid: int) -> str:
        try:
            return os.readlink(f"/proc/{pid}/cwd")
        except Exception:
            return ""

    def _read_fds(self, pid: int, net_inodes: dict[int, dict]) -> tuple[int, list[dict], list[str]]:
        net_conns: list[dict] = []
        open_files: list[str] = []
        count = 0
        try:
            fd_dir = pathlib.Path(f"/proc/{pid}/fd")
            fds = list(fd_dir.iterdir())
            count = len(fds)
            for fd in fds[:128]:
                try:
                    target = os.readlink(str(fd))
                    if target.startswith("socket:["):
                        inode = int(target[8:-1])
                        if inode in net_inodes:
                            conn = dict(net_inodes[inode])
                            conn["fd"] = fd.name
                            net_conns.append(conn)
                    elif target.startswith("/") and not target.startswith("/proc"):
                        open_files.append(target)
                except Exception:
                    pass
        except Exception:
            pass
        return count, net_conns, open_files

    def _cpu_percent(self, pid: int, stat_fields: list[str]) -> float:
        try:
            utime = int(stat_fields[13])
            stime = int(stat_fields[14])
            total_ticks = utime + stime
            uptime = float(pathlib.Path("/proc/uptime").read_text().split()[0])
            now = time.monotonic()
            if pid in self._prev_cpu:
                prev_ticks, prev_time = self._prev_cpu[pid]
                elapsed = now - prev_time
                if elapsed > 0:
                    cpu = ((total_ticks - prev_ticks) / CLOCK_TICKS / elapsed) * 100
                    self._prev_cpu[pid] = (total_ticks, now)
                    return round(min(cpu, 100.0 * self._num_cpus), 2)
            self._prev_cpu[pid] = (total_ticks, now)
        except Exception:
            pass
        return 0.0

    def _start_time(self, stat_fields: list[str]) -> float:
        try:
            starttime_ticks = int(stat_fields[21])
            return self._boot_time + (starttime_ticks / CLOCK_TICKS)
        except Exception:
            return 0.0

    def read_all(self) -> dict[int, ProcessNode]:
        net_inodes = self._get_net_inodes()
        processes: dict[int, ProcessNode] = {}

        for entry in pathlib.Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                status = self._read_status(pid)
                if not status:
                    continue

                name = status.get("Name", "")
                ppid = int(status.get("PPid", "0"))
                uid = int(status.get("Uid", "0 0 0 0").split()[0])
                threads = int(status.get("Threads", "1"))
                vm_rss = int(status.get("VmRSS", "0 kB").split()[0])
                vm_size = int(status.get("VmSize", "0 kB").split()[0])
                state_char = status.get("State", "?").split()[0]

                stat_fields: list[str] = []
                try:
                    raw = pathlib.Path(f"/proc/{pid}/stat").read_text()
                    # Name may contain spaces/parens — parse after last )
                    after = raw[raw.rfind(")") + 2:]
                    stat_fields = raw.split()
                    # Re-parse properly
                    stat_text = pathlib.Path(f"/proc/{pid}/stat").read_text()
                    end_paren = stat_text.rfind(")")
                    rest = stat_text[end_paren + 2:].split()
                    stat_fields = stat_text.split("(")[0].split() + [name] + rest
                except Exception:
                    pass

                cpu_pct = self._cpu_percent(pid, stat_fields) if len(stat_fields) > 21 else 0.0
                start_t = self._start_time(stat_fields) if len(stat_fields) > 21 else 0.0

                fds, net_conns, open_files = self._read_fds(pid, net_inodes)

                node = ProcessNode(
                    pid=pid, ppid=ppid, name=name,
                    cmdline=self._read_cmdline(pid),
                    exe=self._read_exe(pid),
                    cwd=self._read_cwd(pid),
                    user=self._uid_to_name(uid), uid=uid,
                    status=state_char, threads=threads,
                    cpu_percent=cpu_pct,
                    mem_rss_kb=vm_rss, mem_vss_kb=vm_size,
                    open_fds=fds, net_connections=net_conns,
                    open_files=open_files,
                    score=0, flags=[],
                    start_time_epoch=start_t,
                )
                processes[pid] = node
            except Exception:
                continue

        # Wire up children
        for node in processes.values():
            if node.ppid in processes:
                processes[node.ppid].children.append(node.pid)

        return processes

    def ancestry(self, pid: int, processes: dict[int, ProcessNode]) -> list[dict]:
        chain: list[dict] = []
        current = pid
        seen: set[int] = set()
        while current in processes and current not in seen:
            seen.add(current)
            n = processes[current]
            chain.append({"pid": n.pid, "name": n.name, "user": n.user})
            current = n.ppid
        return list(reversed(chain))

    def subtree_pids(self, pid: int, processes: dict[int, ProcessNode]) -> list[int]:
        result: list[int] = []
        queue = [pid]
        seen: set[int] = set()
        while queue:
            cur = queue.pop()
            if cur in seen:
                continue
            seen.add(cur)
            result.append(cur)
            if cur in processes:
                queue.extend(processes[cur].children)
        return result
