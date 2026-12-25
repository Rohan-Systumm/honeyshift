"""Which ATT&CK techniques a command shows. IDs and tactics checked against ATT&CK v20.2."""
import re

ATTACK_VERSION = "20"

TECHNIQUES = {
    "T1003.008": ("/etc/passwd and /etc/shadow", "Credential Access"),
    "T1005": ("Data from Local System", "Collection"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1018": ("Remote System Discovery", "Discovery"),
    "T1021.004": ("SSH", "Lateral Movement"),
    "T1027": ("Obfuscated Files or Information", "Stealth"),
    "T1033": ("System Owner/User Discovery", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1049": ("System Network Connections Discovery", "Discovery"),
    "T1053.003": ("Cron", "Persistence"),
    "T1057": ("Process Discovery", "Discovery"),
    "T1059.004": ("Unix Shell", "Execution"),
    "T1059.006": ("Python", "Execution"),
    "T1070.003": ("Clear Command History", "Stealth"),
    "T1070.004": ("File Deletion", "Stealth"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1087.001": ("Local Account", "Discovery"),
    "T1090": ("Proxy", "Command and Control"),
    "T1098.004": ("SSH Authorized Keys", "Persistence"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1136.001": ("Local Account", "Persistence"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Stealth"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1222.002": ("Linux and Mac Permissions", "Defense Impairment"),
    "T1496.001": ("Compute Hijacking", "Impact"),
    "T1548.001": ("Setuid and Setgid", "Privilege Escalation"),
    "T1548.003": ("Sudo and Sudo Caching", "Privilege Escalation"),
    "T1552.001": ("Credentials In Files", "Credential Access"),
    "T1552.003": ("Shell History", "Credential Access"),
    "T1552.004": ("Private Keys", "Credential Access"),
    "T1560.001": ("Archive via Utility", "Collection"),
    "T1570": ("Lateral Tool Transfer", "Lateral Movement"),
    "T1595.003": ("Wordlist Scanning", "Reconnaissance"),
    "T1685": ("Disable or Modify Tools", "Defense Impairment"),
}

_CMD = r"(?:^|[;&|(`]\s*|\bsudo\s+|\bdo\s+)"
_RULES = [(t, re.compile(p, re.I)) for t, p in [
    ("T1033", _CMD + r"(?:whoami|id|who|w|last)\b"),
    ("T1082", _CMD + r"(?:uname|hostname|lscpu|free|df|uptime)\b|/proc/(?:version|cpuinfo|meminfo)|/etc/(?:os-release|issue)"),
    ("T1087.001", r"/etc/passwd\b"),
    ("T1003.008", r"/etc/shadow\b"),
    ("T1083", _CMD + r"(?:ls|find)\b"),
    ("T1057", _CMD + r"(?:ps|top)\b"),
    ("T1049", _CMD + r"(?:netstat|ss)\b"),
    ("T1016", _CMD + r"(?:ip|ifconfig|route|arp)\b|/etc/(?:resolv\.conf|hosts)\b"),
    ("T1018", _CMD + r"ping\b|\bnmap\b[^;|]*\s-sn\b"),
    ("T1046", r"\bnmap\b(?![^;|]*\s-sn\b)|\bnc\b[^;|]*\s-\w*z"),
    ("T1552.003", r"_history\b|" + _CMD + r"history\s*(?:$|\|)"),
    ("T1552.004", r"id_(?:rsa|ed25519|ecdsa|dsa)|\*?\.pem\b|\.ssh/\*|PRIVATE KEY"),
    ("T1552.001", r"\bgrep\b[^;]*(?:pass|secret|token|api.?key|cred|aws)|(?:cat|less|head|tail|find)\b[^;]*"
                  r"(?:\.env\b|wp-config|\.aws|credentials|\.pgpass|\.my\.cnf|\.netrc|\.git-credentials|\.kube|htpasswd|database\.yml)"),
    ("T1105", _CMD + r"(?:wget|curl|tftp|ftpget)\b[^;|]*(?:https?|ftp)://|" + _CMD + r"scp\s+-t\b"),
    ("T1021.004", _CMD + r"ssh\s+\S"),
    ("T1053.003", r"\bcrontab\s+(?!-l)|>>?\s*/etc/cron|/var/spool/cron"),
    ("T1098.004", r"authorized_keys"),
    ("T1136.001", r"\b(?:useradd|adduser)\b"),
    ("T1070.003", r"history\s+-c|unset\s+HISTFILE|HISTFILE=/dev/null|HISTSIZE=0|>\s*~?\S*_history"),
    ("T1070.004", _CMD + r"rm\s"),
    ("T1222.002", _CMD + r"(?:chmod|chown|chattr)\b"),
    ("T1548.001", r"-perm\s+[-/]?[ug4+]"),
    ("T1548.003", r"\bsudo\s+(?:-l|-i|su)\b"),
    ("T1560.001", _CMD + r"(?:tar\s+-?\w*c|zip|gzip|7z)"),
    ("T1140", r"base64\s+(?:-d|-D|--decode)"),
    ("T1027", r"base64\s+(?:-d|--decode)[^;]*\|\s*(?:ba)?sh"),
    ("T1059.006", r"python3?\s+-c"),
    ("T1685", r"(?:systemctl|service)\s+(?:stop|disable)\b|ufw\s+disable|iptables\s+-F|setenforce\s+0"),
]]

# These mean harm if they were real, so they end with the session isolated.
_REVERSE_SHELL = re.compile(
    r"/dev/(?:tcp|udp)/[^/\s]+/\d+.*0>&1|\b(?:ba)?sh\s+-i\b[^;]*(?:/dev/(?:tcp|udp)|\bnc\b)|"
    r"\b(?:nc|ncat|netcat)\b[^;|]*\s-\w*[ec]\s*\S*sh\b|mkfifo\b.*\bnc\b|socat\b.*exec|"
    r"socket\.socket.*(?:dup2|subprocess|pty\.spawn)|fsockopen.*exec", re.I)
_MINER = re.compile(r"\b(?:xmrig|minerd|cpuminer|ccminer|xmr-stak|kinsing|kdevtmpfsi)\b|stratum\+(?:tcp|ssl)://|--donate-level", re.I)


def techniques(line: str) -> list[str]:
    found = [t for t, rx in _RULES if rx.search(line)]
    if _REVERSE_SHELL.search(line):
        found.append("T1059.004")
    if _MINER.search(line):
        found.append("T1496.001")
    return found


def hostile(line: str) -> str | None:
    """Return why this command should isolate the session, if it should."""
    if _REVERSE_SHELL.search(line):
        return "reverse shell"
    if _MINER.search(line):
        return "cryptominer"
    return None
