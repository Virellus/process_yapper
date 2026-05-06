from __future__ import annotations

import os
import re

KNOWN_BAD_NAMES = {
    "backdoor", "keylogger", "xmrig", "reverse_shell", "ratd",
    "miner", "cryptominer", "coinhive", "minerd", "cpuminer",
    "mimikatz", "metasploit", "msfconsole", "netcat", "ncat",
    "shelld", "revshell", "c2agent", "payload", "implant",
}

HIGH_RISK_PORTS = {
    4444, 4445, 1337, 31337, 9999, 6666, 6667, 6668, 6669,
    1234, 12345, 54321, 8888, 9001, 9050, 5555, 2222,
}

# Legitimate process → expected user(s)
EXPECTED_USERS: dict[str, set[str]] = {
    "sshd":          {"root", "sshd"},
    "nginx":         {"root", "www-data", "nginx"},
    "apache2":       {"root", "www-data"},
    "mysql":         {"root", "mysql"},
    "postgres":      {"root", "postgres"},
    "systemd":       {"root"},
    "cron":          {"root"},
    "rsyslogd":      {"root", "syslog"},
    "dbus-daemon":   {"root", "messagebus"},
}

# Parent processes that should NOT spawn shells
NO_SHELL_PARENTS = {"nginx", "apache2", "httpd", "lighttpd", "php-fpm"}

SHELL_NAMES = {"bash", "sh", "dash", "zsh", "fish", "ksh", "tcsh", "python3", "python"}

B64_RE = re.compile(r"[A-Za-z0-9+/]{64,}={0,2}")
PIPE_EXEC_RE = re.compile(r"\|\s*(ba)?sh|base64\s+-d\s*\||\beval\b.*\$\(")


def score(node) -> tuple[int, list[dict]]:  # node: ProcessNode
    flags: list[dict] = []

    def flag(fid: str, label: str, detail: str, weight: int) -> None:
        flags.append({"id": fid, "label": label, "detail": detail, "weight": weight})

    name = node.name.lower()
    exe = node.exe or ""
    cwd = node.cwd or ""
    cmdline = node.cmdline or ""
    exe_base = os.path.basename(exe).lower()

    # ── Critical flags ───────────────────────────────────────────────────────

    if name in KNOWN_BAD_NAMES:
        flag("known_bad_name", "Known malicious name",
             f"Process name '{node.name}' matches known-bad list", 60)

    if exe and "/tmp" in exe:
        flag("tmp_exe", "Executable in /tmp",
             f"Executable path: {exe}", 55)

    if exe and "/dev/shm" in exe:
        flag("devshm_exe", "Executable in /dev/shm",
             f"Executable path: {exe}", 55)

    if PIPE_EXEC_RE.search(cmdline):
        flag("pipe_exec", "Pipe-to-shell in cmdline",
             f"Command: {cmdline[:120]}", 50)

    # ── High flags ────────────────────────────────────────────────────────────

    if exe and exe_base and name and exe_base != name and exe_base not in ("python3", "python", "python3.11", "python3.10"):
        # Name/exe mismatch — e.g., named "sshd" but exe is python3
        if not exe.startswith("/proc") and exe:
            flag("exe_mismatch", "Name/exe mismatch",
                 f"Process named '{node.name}' but exe is {exe}", 40)

    if cwd in ("/tmp", "/dev/shm") or cwd.startswith("/tmp/"):
        flag("tmp_cwd", "Working directory in /tmp",
             f"CWD: {cwd}", 35)

    for f in node.open_files:
        if "/dev/input" in f:
            flag("dev_input", "Reading /dev/input (keylogger IOC)",
                 f"Open FD: {f}", 40)
            break

    listening_ports = [
        int(c["local"].split(":")[-1])
        for c in node.net_connections
        if c.get("state") == "LISTEN"
    ]
    bad_ports = [p for p in listening_ports if p in HIGH_RISK_PORTS]
    if bad_ports:
        flag("high_risk_port", "Listening on high-risk port",
             f"Ports: {bad_ports}", 40)

    # Parent is web server, child is shell
    # (ppid check done in main after all nodes loaded)

    # ── Medium flags ──────────────────────────────────────────────────────────

    if name in EXPECTED_USERS and node.user not in EXPECTED_USERS[name]:
        flag("wrong_user", f"'{node.name}' running as unexpected user",
             f"Running as '{node.user}', expected: {EXPECTED_USERS[name]}", 30)

    if B64_RE.search(cmdline):
        flag("encoded_arg", "Base64-like string in cmdline",
             f"Arg: {B64_RE.search(cmdline).group()[:40]}...", 25)  # type: ignore[union-attr]

    # kworker impersonation — real kworkers have no exe path
    if name.startswith("kworker") and exe:
        flag("kworker_spoof", "kworker with real exe (kernel threads have none)",
             f"exe: {exe}", 45)

    # sd-pam impersonation
    if name in ("(sd-pam)", "sd-pam") and exe:
        flag("sdpam_spoof", "(sd-pam) with real exe",
             f"exe: {exe}", 35)

    # DGA-like process name (random-looking, long)
    if re.match(r"^[a-f0-9]{12,}$", name):
        flag("dga_name", "Random hex process name (DGA-like)",
             f"Name: {name}", 35)

    # Connections to well-known Tor exit IP ranges
    for conn in node.net_connections:
        remote_ip = conn.get("remote", "").split(":")[0]
        if remote_ip.startswith("185.220.") or remote_ip.startswith("185.130."):
            flag("tor_exit", "Connection to Tor exit node range",
                 f"Remote: {conn['remote']}", 45)
            break

    # /etc/passwd or /etc/shadow open
    sensitive = {"/etc/shadow", "/etc/gshadow", "/etc/sudoers"}
    for f in node.open_files:
        if f in sensitive:
            flag("sensitive_file", f"Sensitive file open: {f}",
                 f"Open file: {f}", 35)
            break

    # Score is sum of weights, capped at 100
    total = min(sum(f["weight"] for f in flags), 100)
    return total, flags


def enrich_parent_child(nodes: dict) -> None:
    """Post-pass: flag web-shell parent-child relationships."""
    for node in nodes.values():
        if node.ppid in nodes:
            parent_name = nodes[node.ppid].name.lower()
            if parent_name in NO_SHELL_PARENTS and node.name.lower() in SHELL_NAMES:
                node.flags.append({
                    "id": "webshell_child",
                    "label": "Shell spawned by web server",
                    "detail": f"Parent is {nodes[node.ppid].name} (PID {node.ppid})",
                    "weight": 50,
                })
                node.score = min(node.score + 50, 100)
