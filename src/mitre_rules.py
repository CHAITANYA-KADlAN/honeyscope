import hashlib, re

RULES = [
    ("Discovery", "T1082", "System Info Discovery", r"\b(uname|lscpu|/proc/cpuinfo|free|df|arch|lshw)\b"),
    ("Discovery", "T1033", "User/Owner Discovery", r"\b(whoami|id|w|who|last)\b"),
    ("Discovery", "T1016", "Network Config Discovery", r"\b(ifconfig|ip\s+a|netstat|ss|arp|route)\b"),
    ("Discovery", "T1057", "Process Discovery", r"\b(ps|top|htop|pgrep)\b"),
    ("Command & Control", "T1105", "Ingress Tool Transfer", r"\b(wget|curl|tftp|ftpget|scp)\b"),
    ("Defense Evasion", "T1222.002", "File Permissions Mod", r"\bchmod\s+(\+x|[0-7]{3,4})\b"),
    ("Defense Evasion", "T1070.003", "Clear Command History", r"\bhistory\s+-c\b|\.bash_history|\bunset\s+HISTFILE\b"),
    ("Persistence", "T1098.004", "SSH Authorized Keys", r"authorized_keys"),
    ("Persistence", "T1053.003", "Cron Scheduled Task", r"\bcrontab\b|/etc/cron|/var/spool/cron"),
    ("Persistence", "T1136.001", "Create Local Account", r"\b(useradd|adduser)\b"),
    ("Credential Access", "T1552.001", "Credentials in Files", r"\bcat\s+(/etc/passwd|/etc/shadow)\b"),
    ("Credential Access", "T1110.002", "Password Change/Crack", r"\b(passwd|chpasswd)\b"),
    ("Impact", "T1496", "Resource Hijacking (Miner)", r"\b(xmrig|minerd|stratum\+tcp|cryptonight|kdevtmpfsi)\b"),
    ("Impact", "T1489", "Service Stop / Kill", r"\b(kill|pkill|killall)\b|\b(systemctl|service)\s+.*stop\b"),
]
COMPILED = [(tac, tid, name, re.compile(pat, re.I)) for tac, tid, name, pat in RULES]
TECH_NAMES = {tid: f"{tid}: {name}" for _, tid, name, _ in RULES} | {"T1059.004": "T1059.004: Unix Shell"}
SPLIT_RE = re.compile(r"\s*(?:;|&&|\|\||\||`|\$\()\s*")
NORMS = [
    (re.compile(r"https?://[^\s\"';|]+"), "<URL>"),
    (re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?\b"), "<IP>"),
    (re.compile(r"ssh-rsa\s+[A-Za-z0-9+/=]+"), "ssh-rsa <PUBKEY>"),
    (re.compile(r"/tmp/[a-zA-Z0-9._-]+"), "/tmp/<TEMPFILE>"),
]
COMMON_PW = {"root", "admin", "123456", "password", "12345678", "ubuntu", "postgres", "test", "guest"}

def analyze_command(raw: str) -> dict:
    subs = [s.strip() for s in SPLIT_RE.split(raw) if s.strip()]
    tacs, tids = set(), set()
    for s in subs:
        for tac, tid, _, rx in COMPILED:
            if rx.search(s): tacs.add(tac); tids.add(tid)
    if not tids and subs: tacs.add("Execution"); tids.add("T1059.004")
    norm = raw.strip()
    for rx, tok in NORMS: norm = rx.sub(tok, norm)
    return {"normalized_cmd": norm, "subcommands": subs, "mitre_tactics": sorted(tacs), "mitre_techniques": sorted(tids)}

def sanitize_pw(pw: str) -> tuple[str, str]:
    p = pw or ""
    return hashlib.sha256(p.encode()).hexdigest()[:16], (p if p.lower() in COMMON_PW else f"<REDACTED_LEN_{len(p)}>")
