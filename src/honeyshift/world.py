"""One attacker's private copy of the fake network.

Every answer the attacker gets goes through an `observe_*` method, which writes
it to the ledger. Every change goes through a `can_*` check against that ledger.
So the network can only change where this attacker has not looked yet.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import posixpath
import random
import time
from dataclasses import asdict, dataclass, field

from .match import compile_pattern

DAY = 86400

# role -> (hostname stem, ports)
ROLES = {
    "mysql": ("db", {22: "ssh", 3306: "mysql"}),
    "postgres": ("pg", {22: "ssh", 5432: "postgresql"}),
    "mongo": ("mongo", {22: "ssh", 27017: "mongodb"}),
    "redis": ("cache", {22: "ssh", 6379: "redis"}),
    "files": ("files", {22: "ssh", 139: "netbios-ssn", 445: "microsoft-ds"}),
    "windows": ("ws", {135: "msrpc", 445: "microsoft-ds", 3389: "ms-wbt-server"}),
    "mssql": ("sql", {135: "msrpc", 445: "microsoft-ds", 1433: "ms-sql-s"}),
    "dc": ("dc", {53: "domain", 88: "kerberos-sec", 389: "ldap", 445: "microsoft-ds"}),
    "web": ("app", {22: "ssh", 80: "http", 443: "https"}),
    "ci": ("ci", {22: "ssh", 8080: "http-proxy"}),
    "search": ("search", {22: "ssh", 9200: "wap-wsp"}),
    "docker": ("docker", {22: "ssh", 2375: "docker"}),
    "k8s": ("k8s", {22: "ssh", 6443: "sun-sr-https", 10250: "kubelet"}),
    "ftp": ("ftp", {21: "ftp", 22: "ssh"}),
    "telnet": ("switch", {23: "telnet"}),
    "vnc": ("kiosk", {22: "ssh", 5900: "vnc"}),
    "winrm": ("mgmt", {135: "msrpc", 445: "microsoft-ds", 5985: "wsman"}),
    "ssh": ("jump", {22: "ssh"}),
}
SERVICES = {p: s for _, ports in ROLES.values() for p, s in ports.items()}
PORT_ROLE = {3306: "mysql", 5432: "postgres", 27017: "mongo", 6379: "redis", 445: "files",
             139: "files", 3389: "windows", 1433: "mssql", 389: "dc", 88: "dc", 80: "web",
             443: "web", 8080: "ci", 9200: "search", 2375: "docker", 6443: "k8s",
             10250: "k8s", 21: "ftp", 23: "telnet", 5900: "vnc", 5985: "winrm", 22: "ssh"}
# Decoy ports that a default nmap scan (its top 1000) does not cover
NOT_TOP_1000 = {6379, 2375, 6443, 10250}

BINARIES = ("arp awk base64 bash cat chmod chown clear cp crontab curl cut date df echo env find free "
            "grep head hostname id ifconfig ip kill last ls md5sum mkdir mv mysql nc netstat nmap ping "
            "printf ps psql pwd python3 rm route scp sed seq sh sha256sum sleep sort ss ssh su sudo "
            "systemctl tail tar tee touch tr uname uniq uptime w wc wget which who whoami xargs").split()


@dataclass
class Node:
    kind: str = "file"  # file | dir
    content: str | None = ""  # None means "write it on first look"
    owner: str = "root"
    mode: int = 0o644
    mtime: float = 0
    origin: str = "base"  # base | planted | attacker


@dataclass
class Host:
    name: str
    ip: str
    role: str
    ports: dict[int, str]
    files: dict[str, Node] = field(default_factory=dict)
    users: list[str] = field(default_factory=list)


@dataclass
class Ledger:
    """What this attacker has already been told."""
    hosts: dict[str, bool] = field(default_factory=dict)
    swept: list[str] = field(default_factory=list)
    ports: dict[str, dict[int, bool]] = field(default_factory=dict)
    all_ports: list[str] = field(default_factory=list)
    listed: dict[str, dict[str, str]] = field(default_factory=dict)  # host -> dir -> visible|all
    absent: dict[str, list[str]] = field(default_factory=dict)
    queries: dict[str, list[dict]] = field(default_factory=dict)
    bad_names: list[str] = field(default_factory=list)
    creds: dict[str, bool] = field(default_factory=dict)
    attempts: int = 0


def norm(path: str) -> str:
    path = posixpath.normpath(path)
    return "/" + path.lstrip("/")


def under(path: str, root: str) -> bool:
    return root == "/" or path == root or path.startswith(root + "/")


class World:
    def __init__(self, attacker: str, seed: int | None = None, now: float | None = None):
        self.attacker = attacker
        self.seed = random.SystemRandom().getrandbits(64) if seed is None else seed
        self.created = now or time.time()
        self.boot = self.created - 43 * DAY - 11040
        self.isolated = False
        self.isolated_why = ""
        self.ledger = Ledger()
        self.tokens: list[dict] = []
        self.history: list[str] = []
        self.hosts: dict[str, Host] = {}
        self.generic_scan_done = False
        rng = self.rng("base")
        self.net = f"10.{rng.randint(11, 90)}.{rng.randint(0, 60)}"
        self.company = rng.choice(["larkfield", "northmoor", "brightwell", "cedarline", "tidewater"])
        self.svc = rng.choice(["deploy", "svc-app", "ops"])
        web = Host("web01", f"{self.net}.10", "entry", {21: "ftp", 22: "ssh", 80: "http"},
                   users=[self.svc])
        self.hosts[web.ip] = web
        self.entry = web
        self.ledger.hosts[web.ip] = True
        self.ledger.all_ports.append(web.ip)  # its own open ports are fixed from the start
        self._base_files(web)
        gw = Host("gw", f"{self.net}.1", "gateway", {53: "domain"})
        self.hosts[gw.ip] = gw
        self.ledger.all_ports.append(gw.ip)
        self.add_host("files")

    def rng(self, *key) -> random.Random:
        """Random numbers that are the same every time for the same key."""
        raw = "|".join(map(str, (self.seed, *key))).encode()
        return random.Random(int.from_bytes(hashlib.sha256(raw).digest()[:8], "big"))

    # ---- hosts and ports -------------------------------------------------

    def host_known_down(self, ip: str) -> bool:
        if ip in self.hosts:
            return False
        if ip in self.ledger.hosts:
            return True
        addr = ipaddress.ip_address(ip)
        return any(addr in ipaddress.ip_network(n) for n in self.ledger.swept)

    def add_host(self, role: str, within=None, ip: str | None = None) -> Host | None:
        """Add a host at an address this attacker has not checked. None if there is none."""
        stem, ports = ROLES[role]
        rng = self.rng("host", role, len(self.hosts))
        options = [ip] if ip else [f"{self.net}.{n}" for n in rng.sample(range(11, 250), 239)]
        spot = next((c for c in options if c not in self.hosts and not self.host_known_down(c)
                     and (within is None or ipaddress.ip_address(c) in within)), None)
        if spot is None:
            return None
        taken = {h.name for h in self.hosts.values()} | set(self.ledger.bad_names)
        name = next(n for n in (f"{stem}{i:02d}" for i in range(1, 1000)) if n not in taken)
        user = {"mysql": "dbadmin", "postgres": "postgres"}.get(role, self.svc)
        host = Host(name, spot, role, dict(ports), users=[user])
        if 22 in ports:
            self._base_files(host)
        self.hosts[spot] = host
        return host

    def port_seen(self, ip: str, port: int) -> bool:
        return ip in self.ledger.all_ports or port in self.ledger.ports.get(ip, {})

    def open_port(self, host: Host, port: int) -> bool:
        if port in host.ports:
            return True
        if self.port_seen(host.ip, port):
            return False
        host.ports[port] = SERVICES.get(port, "unknown")
        return True

    def observe_host(self, ip: str) -> Host | None:
        host = self.hosts.get(ip)
        self.ledger.hosts[ip] = host is not None
        return host

    def observe_sweep(self, network) -> None:
        net = str(network)
        if net not in self.ledger.swept:
            self.ledger.swept.append(net)

    def observe_port(self, ip: str, port: int) -> bool:
        host = self.observe_host(ip)
        is_open = bool(host and port in host.ports)
        if host:
            self.ledger.ports.setdefault(ip, {})[port] = is_open
        return is_open

    def observe_all_ports(self, ip: str) -> None:
        if ip not in self.ledger.all_ports:
            self.ledger.all_ports.append(ip)

    def resolve(self, name: str) -> str | None:
        try:
            return str(ipaddress.IPv4Address(name))
        except ValueError:
            pass
        if name == "localhost":
            return "127.0.0.1"
        short = name.removesuffix(f".{self.company}.internal")
        for h in self.hosts.values():
            if h.name == short:
                self.observe_host(h.ip)
                return h.ip
        if name not in self.ledger.bad_names:
            self.ledger.bad_names.append(name)
        return None

    # ---- files -----------------------------------------------------------

    def can_add(self, host: Host, path: str, content: str) -> bool:
        """Would a new file here disagree with anything already shown?"""
        led, absent = self.ledger, set(self.ledger.absent.get(host.ip, ()))
        if path in host.files:
            return False
        cur, new = "", []
        for part in path.strip("/").split("/"):
            parent, cur = cur or "/", f"{cur}/{part}"
            if cur in absent:
                return False
            if cur in host.files:
                if host.files[cur].kind != "dir":
                    return False
                continue
            if not new:
                seen = led.listed.get(host.ip, {}).get(parent)
                if seen == "all" or (seen == "visible" and not part.startswith(".")):
                    return False
            new.append(cur)
        for q in led.queries.get(host.ip, ()):
            if q["type"] == "name":
                for p in new:
                    base = posixpath.basename(p)
                    base, pat = (base.lower(), q["pat"].lower()) if q["icase"] else (base, q["pat"])
                    if under(p, q["root"]) and fnmatch.fnmatchcase(base, pat):
                        return False
            elif under(path, q["root"]):
                hit = compile_pattern(q["pat"], q["icase"], q["ext"], q["fixed"])
                if any(hit(line) for line in content.splitlines()):
                    return False
        return True

    def put(self, host: Host, path: str, content: str | None, owner="root", mode=0o644,
            origin="base", mtime: float | None = None, kind="file") -> Node:
        """Write a node without any checks, making parent folders as needed."""
        when = mtime or self.created - self.rng("mtime", host.ip, path).randint(3 * DAY, 300 * DAY)
        parent = posixpath.dirname(path)
        if parent != path and parent not in host.files:
            self.put(host, parent, "", owner, 0o700 if parent.endswith(("/.ssh", "/.aws")) else 0o755,
                     origin, when, "dir")
        node = Node(kind, content, owner, mode, when, origin)
        host.files[path] = node
        gone = self.ledger.absent.get(host.ip)
        if gone and path in gone:  # only the attacker can write here, so it is their own change
            gone.remove(path)
        return node

    def remove(self, host: Host, path: str) -> None:
        for p in [p for p in host.files if under(p, path)]:
            del host.files[p]
            self.ledger.absent.setdefault(host.ip, []).append(p)

    def observe_path(self, host: Host, path: str) -> Node | None:
        node = host.files.get(path)
        if node is None:
            gone = self.ledger.absent.setdefault(host.ip, [])
            if path not in gone:
                gone.append(path)
            return None
        if node.content is None:
            node.content = self._first_look(host, path)
        return node

    def children(self, host: Host, path: str) -> list[str]:
        prefix = "/" if path == "/" else path + "/"
        return sorted(p[len(prefix):] for p in host.files
                      if p != "/" and p.startswith(prefix) and "/" not in p[len(prefix):])

    def observe_list(self, host: Host, path: str, hidden: bool) -> list[str]:
        seen = self.ledger.listed.setdefault(host.ip, {})
        if seen.get(path) != "all":
            seen[path] = "all" if hidden else "visible"
        return [n for n in self.children(host, path) if hidden or not n.startswith(".")]

    def observe_query(self, host: Host, kind: str, root: str, pat: str, icase=False,
                      ext=False, fixed=False) -> None:
        q = {"type": kind, "root": root, "pat": pat, "icase": icase, "ext": ext, "fixed": fixed}
        qs = self.ledger.queries.setdefault(host.ip, [])
        if q not in qs:
            qs.append(q)

    # ---- content written the first time someone looks ----------------------

    def _first_look(self, host: Host, path: str) -> str:
        if path == "/etc/passwd":
            rows = ["root:x:0:0:root:/root:/bin/bash", "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
                    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
                    "sshd:x:110:65534::/run/sshd:/usr/sbin/nologin"]
            rows += [f"{u}:x:{1000 + i}:{1000 + i}::/home/{u}:/bin/bash" for i, u in enumerate(host.users)]
            return "\n".join(rows) + "\n"
        if path == "/etc/shadow":
            rng = self.rng("shadow", host.ip)
            abc = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            def h(n):
                return "".join(rng.choices(abc, k=n))
            return "".join(f"{u}:$6${h(16)}${h(86)}:20301:0:99999:7:::\n" for u in ["root", *host.users])
        if path == "/etc/hosts":
            rows = ["127.0.0.1 localhost", f"127.0.1.1 {host.name}"]
            for h in list(self.hosts.values()):
                self.observe_host(h.ip)
                rows.append(f"{h.ip} {h.name}.{self.company}.internal {h.name}")
            return "\n".join(rows) + "\n"
        if path.endswith("/.bash_history"):
            near = next(h for h in self.hosts.values() if h.role == "files")
            self.observe_host(near.ip)
            return (f"cd /opt/app\ngit pull\nsudo systemctl restart app\nping {near.name}\n"
                    f"ssh {self.svc}@{near.ip}\ntail -f /var/log/nginx/access.log\nexit\n")
        return ""

    def user_exists(self, host: Host, user: str) -> bool:
        """Say whether a login exists, adding it if /etc/passwd has not been read."""
        if user == "root" or user in host.users:
            return True
        node = host.files.get("/etc/passwd")
        home = f"/home/{user}"
        if node is None or node.content is not None or not self.can_add(host, f"{home}/.profile", ""):
            return False
        host.users.append(user)
        self._home(host, user)
        return True

    def _home(self, host: Host, user: str) -> None:
        home = "/root" if user == "root" else f"/home/{user}"
        self.put(host, home, "", user, 0o700 if user == "root" else 0o755, kind="dir")
        self.put(host, f"{home}/.bashrc", "# ~/.bashrc\nalias ll='ls -alF'\n", user)
        self.put(host, f"{home}/.profile", '. "$HOME/.bashrc"\n', user)
        self.put(host, f"{home}/.bash_history", None, user, 0o600)

    def _base_files(self, host: Host) -> None:
        def f(path, text, owner="root", mode=0o644):
            self.put(host, path, text, owner, mode)
        co, svc = self.company, self.svc
        for d in ("/", "/boot", "/dev", "/mnt", "/run", "/srv", "/tmp", "/opt", "/var/backups", "/var/lib"):
            self.put(host, d, "", mode=0o777 if d == "/tmp" else 0o755, kind="dir")
        for b in BINARIES:
            f(f"/bin/{b}", "\x7fELF\x02\x01\x01", mode=0o755)
            f(f"/usr/bin/{b}", "\x7fELF\x02\x01\x01", mode=0o755)
        f("/etc/passwd", None)
        f("/etc/shadow", None, mode=0o600)
        f("/etc/hosts", None)
        f("/etc/hostname", host.name + "\n")
        f("/etc/os-release", 'PRETTY_NAME="Ubuntu 22.04.5 LTS"\nNAME="Ubuntu"\nVERSION_ID="22.04"\nID=ubuntu\n')
        f("/etc/issue", "Ubuntu 22.04.5 LTS \\n \\l\n")
        f("/etc/resolv.conf", f"nameserver {self.net}.1\nsearch {co}.internal\n")
        f("/etc/crontab", "SHELL=/bin/sh\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n")
        f("/etc/ssh/sshd_config", "Port 22\nPermitRootLogin yes\nUsePAM yes\n")
        f("/proc/version", "Linux version 5.15.0-139-generic (buildd@lcy02) (gcc 11.4.0) #149-Ubuntu SMP\n")
        f("/proc/cpuinfo", "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n"
                           "processor\t: 1\nmodel name\t: Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz\n")
        f("/proc/meminfo", "MemTotal:        4015512 kB\nMemFree:          412220 kB\n")
        f("/var/log/syslog", f"systemd[1]: Started Daily apt download activities.\n{host.name} CRON[2211]: session opened\n")
        for u in ["root", *host.users]:
            self._home(host, u)
        if host.role == "entry":
            f("/etc/nginx/nginx.conf", "user www-data;\nworker_processes auto;\nhttp { include sites-enabled/*; }\n")
            f("/opt/app/app.py", "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.get('/health')\n"
                                 "def health():\n    return 'ok'\n", svc)
            f("/opt/app/requirements.txt", "flask==3.0.3\ngunicorn==22.0.0\n", svc)
            f("/opt/app/config/settings.ini", f"[app]\nname = {co}-portal\nworkers = 4\n", svc)
            title = co.capitalize()
            f("/var/www/html/index.html", f"<!doctype html><title>{title} Portal</title><h1>{title} Portal</h1>"
              '<p>Internal use only.</p><p><a href="/admin/">Staff sign in</a></p>\n', "www-data")
            f("/var/www/html/robots.txt", "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n", "www-data")
            f("/var/www/html/admin/index.html", f"<!doctype html><title>Sign in</title><h1>{title} staff</h1>"
              '<form method="post"><input name="username"><input name="password" type="password">'
              "<button>Sign in</button></form>\n", "www-data")
            f("/srv/ftp/README.txt", "Drop box for partner uploads. Files are removed after 30 days.\n")
            f("/srv/ftp/pub/price-list-2026.csv", "sku,price\nLF-100,18.50\nLF-220,42.00\n")
        elif host.role in ("mysql", "postgres"):
            f("/var/backups/README", "Nightly dumps move to the files server at 02:30.\n")
        elif host.role == "files":
            f("/srv/share/finance/2026-budget.csv", "team,budget\nplatform,410000\nsupport,180000\n")
            f("/srv/share/it/onboarding.txt", "New laptops: image, join domain, hand over.\n")

    # ---- saving ------------------------------------------------------------

    def dump(self) -> str:
        d = {k: v for k, v in self.__dict__.items() if k not in ("hosts", "entry", "ledger")}
        d["entry"] = self.entry.ip
        d["hosts"] = [asdict(h) for h in self.hosts.values()]
        d["ledger"] = asdict(self.ledger)
        return json.dumps(d)

    @classmethod
    def load(cls, text: str) -> "World":
        d = json.loads(text)
        w = cls.__new__(cls)
        hosts, entry, led = d.pop("hosts"), d.pop("entry"), d.pop("ledger")
        w.__dict__.update(d)
        w.hosts = {}
        for h in hosts:
            h["ports"] = {int(p): s for p, s in h["ports"].items()}
            h["files"] = {p: Node(**n) for p, n in h["files"].items()}
            w.hosts[h["ip"]] = Host(**h)
        led["ports"] = {ip: {int(p): o for p, o in ps.items()} for ip, ps in led["ports"].items()}
        w.ledger = Ledger(**led)
        w.entry = w.hosts[entry]
        return w
