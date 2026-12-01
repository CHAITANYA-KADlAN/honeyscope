"""Heuristic mapping of shell commands to MITRE ATT&CK, plus normalization used for campaign clustering.
Rules are heuristics: verify IDs at attack.mitre.org before quoting them. Each sub-command is matched separately."""
from __future__ import annotations

import re

_PREFIX = r"^(?:sudo\s+|busybox\s+|nohup\s+|exec\s+|time\s+)*"


def _cmd(names: str) -> str:  # command name at the start of a sub-command
    return _PREFIX + rf"(?:{names})\b"


RULES = [
    ("Discovery", "T1082", "System Information Discovery", _cmd("uname|lscpu|free|df|arch|lshw|nproc|hostnamectl|dmidecode|lsb_release") + r"|/proc/(?:cpuinfo|meminfo|version)"),
    ("Discovery", "T1033", "System Owner/User Discovery", _cmd("whoami|id|w|who|last|users")),
    ("Discovery", "T1016", "System Network Configuration Discovery", _cmd("ifconfig|netstat|ss|arp|route") + r"|" + _PREFIX + r"ip\s+(?:a|addr|r|route|link)\b"),
    ("Discovery", "T1057", "Process Discovery", _cmd("ps|top|htop|pgrep")),
    ("Discovery", "T1083", "File and Directory Discovery", _cmd("ls|find|locate")),
    ("Discovery", "T1087.001", "Account Discovery: Local Account", r"/etc/passwd"),
    ("Command and Control", "T1105", "Ingress Tool Transfer", _cmd("wget|curl|tftp|ftpget|scp|sftp")),
    ("Defense Evasion", "T1222.002", "Linux File and Directory Permissions Modification", _cmd("chmod|chown")),
    ("Defense Evasion", "T1070.003", "Clear Command History", r"history\s+-c|\.bash_history|unset\s+HISTFILE|HISTSIZE=0"),
    ("Defense Evasion", "T1070.004", "File Deletion", _cmd("rm")),
    ("Persistence", "T1098.004", "SSH Authorized Keys", r"authorized_keys"),
    ("Persistence", "T1053.003", "Cron", r"\bcrontab\b|/etc/cron|/var/spool/cron"),
    ("Persistence", "T1136.001", "Create Account: Local Account", _cmd("useradd|adduser")),
    ("Persistence", "T1098", "Account Manipulation", _cmd("passwd|chpasswd|usermod")),
    ("Credential Access", "T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", r"/etc/shadow"),
    ("Impact", "T1496", "Resource Hijacking", r"xmrig|minerd|stratum\+tcp|cryptonight|kdevtmpfsi|--donate-level"),
    ("Impact", "T1489", "Service Stop", r"\b(?:systemctl|service)\s+.*\bstop\b"),
]
BASELINE = ("Execution", "T1059.004", "Unix Shell")
COMPILED = [(tac, tid, re.compile(pat, re.I)) for tac, tid, _, pat in RULES]
TECH_NAMES = {tid: f"{tid}: {name}" for _, tid, name, _ in RULES} | {BASELINE[1]: f"{BASELINE[1]}: {BASELINE[2]}",
                                                                      "T1110.001": "T1110.001: Password Guessing", "T1078": "T1078: Valid Accounts"}
SPLIT_RE = re.compile(r"\s*(?:;|&&|\|\||\||`|\$\()\s*")
MAX_LEN = 2000  # bound work on attacker-controlled input
NORMS = [
    (re.compile(r"""(echo\s+(?:-e\s+)?)(['"]).*?\2(?=\s*\|\s*(?:chpasswd|passwd)\b)"""), r'\1"<SECRET>"'),
    (re.compile(r"https?://[^\s\"';|]+"), "<URL>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"ssh-(?:rsa|ed25519|dss)\s+[A-Za-z0-9+/=]+"), "ssh-<KEYTYPE> <KEY>"),
    (re.compile(r"/(?:tmp|var/tmp|dev/shm|var/run|mnt)/[\w.\-]+"), "/<TMPDIR>/<FILE>"),
    (re.compile(r"\b[0-9a-f]{16,}\b", re.I), "<HEX>"),
    (re.compile(r"\b(?=[A-Za-z]*\d)(?=\d*[A-Za-z])[A-Za-z0-9]{30,}\b"), "<TOKEN>"),
    (re.compile(r"\b\d{3,}\b"), "<N>"),
]


def normalize(cmd: str) -> str:
    """Strip volatile parts (URLs, IPs, keys, temp files, hashes, numbers) so one playbook gets one fingerprint."""
    out = str(cmd or "")[:MAX_LEN].strip()
    for rx, token in NORMS:
        out = rx.sub(token, out)
    return re.sub(r"\s+", " ", out)


def analyze_command(raw: str) -> dict:
    raw = str(raw or "")[:MAX_LEN]
    subs = [s.strip() for s in SPLIT_RE.split(raw) if s.strip()]
    tacs, tids = set(), set()
    for s in subs:
        for tac, tid, rx in COMPILED:
            if rx.search(s):
                tacs.add(tac)
                tids.add(tid)
    if subs:
        tacs.add(BASELINE[0])
        tids.add(BASELINE[1])
    return {"normalized_cmd": normalize(raw), "subcommands": subs, "mitre_tactics": sorted(tacs), "mitre_techniques": sorted(tids)}
