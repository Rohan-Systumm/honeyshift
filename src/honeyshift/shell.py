"""A simulated shell. Nothing here runs a program, opens a socket or touches a real file."""
from __future__ import annotations

import asyncio
import base64
import fnmatch
import hashlib
import ipaddress
import posixpath
import re
import shlex
import time
from dataclasses import dataclass, field

import asyncssh

from . import attack
from .match import compile_pattern
from .parse import ParseError, parse
from .shaper import Shaper
from .world import BINARIES, SERVICES, Host, World, norm, under

MAX_STEPS = 2500  # commands run for one input line
MAX_OUTPUT = 400_000
MAX_FILE = 64_000
MAX_READ = 4_000_000  # characters read from files for one input line
MAX_WORDS = 200_000  # characters in one command's arguments
MAX_STORED = 1_000_000  # characters of attacker files kept per host
VERSIONS = {"ssh": "OpenSSH 8.9p1 Ubuntu 3ubuntu0.10", "http": "nginx 1.18.0", "https": "nginx 1.18.0",
            "mysql": "MySQL 8.0.39", "postgresql": "PostgreSQL DB 14.12", "redis": "Redis key-value store 6.0.16",
            "mongodb": "MongoDB 5.0.29", "ftp": "vsftpd 3.0.5", "microsoft-ds": "Samba smbd 4.15.13",
            "netbios-ssn": "Samba smbd 4.15.13", "http-proxy": "Jetty 10.0.20"}


@dataclass
class IO:
    stdin: str | None = None
    out: list[str] = field(default_factory=list)
    err: list[str] = field(default_factory=list)


@dataclass
class Seat:
    """Who the attacker currently is, and where."""
    host: Host
    user: str
    cwd: str


class Stop(Exception):
    """The line hit a limit."""


class Shell:
    def __init__(self, world: World, emit, user: str, ask=None, write=None, delay: float = 1.0):
        self.w, self.emit_raw = world, emit
        self.shaper = Shaper(world, lambda kind, **d: emit(kind, (), **d))
        self.ask, self.write, self.delay = ask, write, delay
        self.seats = [Seat(world.entry, user, "")]
        self.seats[0].cwd = self.home()
        self.vars: dict[str, str] = {}
        self.status = 0
        self.steps = self.size = self.loaded = 0
        self.closed = False
        self.waited = 0.0

    # ---- helpers ---------------------------------------------------------------

    @property
    def s(self) -> Seat:
        return self.seats[-1]

    @property
    def host(self) -> Host:
        return self.s.host

    def home(self) -> str:
        return "/root" if self.s.user == "root" else f"/home/{self.s.user}"

    def prompt(self) -> str:
        cwd = self.s.cwd
        cwd = "~" + cwd[len(self.home()):] if under(cwd, self.home()) else cwd
        return f"{self.s.user}@{self.host.name}:{cwd}{'#' if self.s.user == 'root' else '$'} "

    def path(self, p: str) -> str:
        if p == "~" or p.startswith("~/"):
            p = self.home() + p[1:]
        return norm(posixpath.join(self.s.cwd, p))

    def allowed(self, path: str, need: int = 4) -> bool:
        """Can the current user reach this path (and read or write it, if it exists)?"""
        if self.s.user == "root":
            return True
        cur = ""
        parts = path.strip("/").split("/")
        for i, part in enumerate(parts):
            cur += "/" + part
            node = self.host.files.get(cur)
            if node is None:
                return True
            bit = need if i == len(parts) - 1 else 1
            if not (node.mode & bit or (node.owner == self.s.user and node.mode & (bit << 6))):
                return False
        return True

    def read(self, name: str, io: IO, cmd: str) -> str | None:
        path = self.path(name)
        if not self.allowed(path):
            io.err.append(f"{cmd}: {name}: Permission denied\n")
            return None
        self.shaper.on_file_request(self.host, path)
        node = self.w.observe_path(self.host, path)
        if node is None:
            io.err.append(f"{cmd}: {name}: No such file or directory\n")
        elif node.kind == "dir":
            io.err.append(f"{cmd}: {name}: Is a directory\n")
        else:
            self.loaded += len(node.content)
            if self.loaded > MAX_READ:
                raise Stop
            return node.content
        return None

    def save(self, name: str, text: str, append: bool, io: IO) -> bool:
        path = self.path(name)
        if path == "/dev/null":
            return True
        node = self.host.files.get(path)
        parent = self.host.files.get(posixpath.dirname(path))
        if parent is None or parent.kind != "dir":
            self.w.observe_path(self.host, posixpath.dirname(path))
            io.err.append(f"-bash: {name}: No such file or directory\n")
            return False
        if node and node.kind == "dir":
            io.err.append(f"-bash: {name}: Is a directory\n")
            return False
        if not self.allowed(path if node else posixpath.dirname(path), 2):
            io.err.append(f"-bash: {name}: Permission denied\n")
            return False
        theirs = [len(n.content or "") for n in self.host.files.values() if n.origin == "attacker"]
        if len(theirs) > 200 or sum(theirs) + len(text) > MAX_STORED:
            io.err.append(f"-bash: {name}: No space left on device\n")
            return False
        old = (self.w.observe_path(self.host, path).content if node else "") if append else ""
        owner, mode = (node.owner, node.mode) if node else (self.s.user, 0o644)
        self.w.put(self.host, path, (old + text)[:MAX_FILE], owner, mode, "attacker", time.time())
        return True

    async def pause(self, seconds: float) -> None:
        seconds = min(seconds, max(0.0, 20 - self.waited))
        self.waited += seconds
        await asyncio.sleep(seconds * self.delay)

    def inside(self, ip: str) -> bool:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(f"{self.w.net}.0/24")

    def reach(self, ip: str, port: int) -> str:
        """Answer a connection attempt: open, refused, down or outside."""
        if ip.startswith("127."):
            ip = self.host.ip
        if not self.inside(ip):
            return "outside"
        self.shaper.on_scan(ipaddress.ip_network(ip), [port])
        if self.w.observe_port(ip, port):
            return "open"
        return "refused" if ip in self.w.hosts else "down"

    def use_token(self, token: dict, where: str) -> None:
        self.emit_raw("honeytoken used", ("T1078",), token=token["kind"], path=token["path"], where=where)

    # ---- running lines -----------------------------------------------------------

    async def run_line(self, line: str) -> None:
        """Run one line typed by the attacker, writing output as it is produced."""
        line = line[:8000]
        if not line.strip():
            return
        self.steps = self.size = self.loaded = 0
        self.waited = 0.0
        self.w.history = (self.w.history + [line[:500]])[-500:]
        self.emit_raw("command", attack.techniques(line), line=line, host=self.host.name, user=self.s.user)
        try:
            await self.script(line, IO(), top=True)
        except Stop:
            self.write("-bash: fork: retry: Resource temporarily unavailable\n")
        except RecursionError:
            self.write("Segmentation fault (core dumped)\n")

    async def script(self, text: str, io: IO, top=False, depth=0) -> None:
        if depth > 8:
            raise Stop
        why = attack.hostile(text)
        if why:
            if not top:
                self.emit_raw("command", attack.techniques(text), line=text, host=self.host.name,
                              user=self.s.user, nested=True)
            self.shaper.isolate(why)
            await self.pause(8 if why == "reverse shell" else 1)
            if why == "reverse shell":
                io.err.append("-bash: connect: Connection timed out\n")
                self.status = 1
            self.flush(io, top)
            return
        try:
            tree = parse(text)
        except ParseError as e:
            io.err.append(f"-bash: {e}\n")
            self.status = 2
            self.flush(io, top)
            return
        await self.lines(tree, io, top, depth)

    def flush(self, io: IO, top: bool) -> None:
        if top:
            self.write("".join(io.out + io.err))
            io.out.clear()
            io.err.clear()

    async def lines(self, tree, io, top, depth) -> None:
        for link, pipe in tree:
            if self.closed:
                return
            if (link == "&&" and self.status) or (link == "||" and not self.status):
                continue
            await self.pipeline(pipe, io, top, depth)
            self.flush(io, top)

    async def pipeline(self, pipe, io, top, depth) -> None:
        stdin = io.stdin
        for i, cmd in enumerate(pipe):
            last = i == len(pipe) - 1
            sub = IO(stdin)
            # A loop that ends the pipeline can show its output as it goes
            live = top and last and cmd[0] == "for"
            await self.command(cmd, sub, live, depth)
            io.err += sub.err
            stdin = "".join(sub.out)
            self.size += len(stdin) + sum(map(len, sub.err))
            if self.size > MAX_OUTPUT:
                raise Stop
        io.out.append(stdin)

    async def command(self, cmd, io, live, depth) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise Stop
        if self.steps % 50 == 0:
            await asyncio.sleep(0)
        if cmd[0] == "group":
            return await self.lines(cmd[1], io, False, depth + 1)
        if cmd[0] == "for":
            _, name, words, body = cmd
            for value in await self.words(words, depth):
                self.vars[name] = value
                await self.lines(body, io, live, depth + 1)
            return
        _, words, redirects = cmd
        args = await self.words(words, depth)
        inner, merge, ok = IO(io.stdin), False, True
        targets = []
        for op, target in redirects:
            if op == "2>&1":
                merge = True
                continue
            name = "".join(await self.words([target], depth))
            if op == "<":
                text = self.read(name, io, "-bash")
                ok = ok and text is not None
                inner.stdin = text
            elif op == ">&" and name in ("2", "1"):
                continue
            else:
                targets.append((op, name))
        if not ok:
            self.status = 1
            return
        while args and re.fullmatch(r"[A-Za-z_]\w*=.*", args[0], re.S):
            k, _, v = args.pop(0).partition("=")
            if len(self.vars) < 200:
                self.vars[k] = v
            self.status = 0
        if args:
            self.status = await self.execute(args, inner, depth) or 0
        for op, name in targets:
            if op.startswith("2"):
                text, inner.err = "".join(inner.err), []
            elif op.startswith("&") or op == ">&" or merge:
                text, inner.out, inner.err = "".join(inner.out + inner.err), [], []
            else:
                text, inner.out = "".join(inner.out), []
            if not self.save(name, text, op.endswith(">>"), io):
                self.status = 1
        if merge:
            inner.out, inner.err = inner.out + inner.err, []
        io.out += inner.out
        io.err += inner.err

    async def words(self, words, depth) -> list[str]:
        out: list[str] = []
        total = 0
        for word in words:
            fields, globby, split = [""], False, False
            for kind, text, quoted in word:
                if kind == "var":
                    text = self.var(text)
                elif kind == "sub":
                    sub = IO()
                    await self.script(text, sub, depth=depth + 1)
                    text = "".join(sub.out).rstrip("\n")
                if kind != "lit" and not quoted:
                    parts = text.split() or [""]
                    fields[-1] += parts[0]
                    fields += parts[1:]
                    split = True
                else:
                    fields[-1] += text
                    if not quoted:
                        globby = globby or any(c in text for c in "*?[")
            quoted_any = any(q for _, _, q in word)
            if not quoted_any:
                fields = [b for f in fields for b in self.braces(f)]
                fields = [self.home() + f[1:] if f == "~" or f.startswith("~/") else f for f in fields]
            if split and fields == [""] and not quoted_any:
                continue
            for f in fields:
                out += (self.glob(f) if globby else None) or [f]
            total += sum(map(len, fields))
            if len(out) > 5000 or total > MAX_WORDS:
                raise Stop
        return out

    def var(self, name: str) -> str:
        fixed = {"HOME": self.home(), "USER": self.s.user, "PWD": self.s.cwd, "SHELL": "/bin/bash",
                 "HOSTNAME": self.host.name, "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                 "?": str(self.status), "$": "24117", "UID": str(self.uid(self.s.user))}
        return self.vars.get(name, fixed.get(name, ""))

    @staticmethod
    def braces(word: str) -> list[str]:
        m = re.search(r"\{(-?\d{1,6})\.\.(-?\d{1,6})\}", word)
        if m:
            a, b = int(m[1]), int(m[2])
            if abs(b - a) > 4096:
                raise Stop
            step = 1 if b >= a else -1
            return [word[:m.start()] + str(n) + word[m.end():] for n in range(a, b + step, step)]
        m = re.search(r"\{([^{}]*,[^{}]*)\}", word)
        if m:
            return [word[:m.start()] + p + word[m.end():] for p in m[1].split(",")]
        return [word]

    def glob(self, pattern: str) -> list[str]:
        found = [("/" if pattern.startswith("/") else "", "/" if pattern.startswith("/") else self.s.cwd)]
        for part in pattern.strip("/").split("/"):
            nxt = []
            for shown, real in found:
                if any(c in part for c in "*?["):
                    node = self.host.files.get(real)
                    if node is None or node.kind != "dir" or not self.allowed(real):
                        continue
                    names = self.w.observe_list(self.host, real, part.startswith("."))
                    nxt += [(shown + n + "/", norm(real + "/" + n)) for n in names if fnmatch.fnmatchcase(n, part)]
                else:
                    nxt.append((shown + part + "/", norm(real + "/" + part)))
            found = nxt[:2000]
        return [shown.rstrip("/") for shown, real in found if real in self.host.files]

    async def execute(self, args: list[str], io: IO, depth=0) -> int:
        name = args[0]
        if "/" in name:
            base = posixpath.basename(name)
            path = self.path(name)
            node = self.w.observe_path(self.host, path)
            if node is None:
                io.err.append(f"-bash: {name}: No such file or directory\n")
                return 127
            if node.origin == "attacker":
                if not node.mode & 0o111:
                    io.err.append(f"-bash: {name}: Permission denied\n")
                    return 126
                return await self.run_file(node.content, io, depth)
            if base not in BINARIES:
                io.err.append(f"-bash: {name}: {'Is a directory' if node.kind == 'dir' else 'Permission denied'}\n")
                return 126
            name = base
        fn = getattr(self, "do_" + ALIASES.get(name, name).replace("-", "_"), None)
        if fn is None:
            io.err.append(f"-bash: {name}: command not found\n")
            return 127
        result = fn(args[1:], io) if name not in NESTED else fn(args[1:], io, depth)
        return await result if asyncio.iscoroutine(result) else result

    async def run_file(self, text: str, io: IO, depth: int) -> int:
        if "\x00" in text or "\x7f" in text or "\ufffd" in text:
            return 0
        await self.script(text, io, depth=depth + 1)
        return self.status

    # ---- identity and system -------------------------------------------------------

    def uid(self, user: str) -> int:
        return 0 if user == "root" else 1000 + (self.host.users.index(user) if user in self.host.users else 0)

    def do_whoami(self, a, io):
        io.out.append(self.s.user + "\n")

    def do_id(self, a, io):
        u, n = (a or [self.s.user])[0], self.uid(self.s.user)
        extra = "" if n == 0 else ",27(sudo)"
        io.out.append(f"uid={n}({u}) gid={n}({u}) groups={n}({u}){extra}\n")

    def do_groups(self, a, io):
        io.out.append("root\n" if self.s.user == "root" else f"{self.s.user} sudo\n")

    def do_hostname(self, a, io):
        io.out.append((self.host.ip + " " if "-I" in a else self.host.name) + "\n")

    def do_uname(self, a, io):
        flags = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
        parts = {"s": "Linux", "n": self.host.name, "r": "5.15.0-139-generic", "v": "#149-Ubuntu SMP Fri Apr 11 22:06:13 UTC 2025",
                 "m": "x86_64", "o": "GNU/Linux"}
        want = "snrvmo" if "a" in flags or "--all" in a else flags or "s"
        io.out.append(" ".join(v for k, v in parts.items() if k in want) + "\n")

    def do_uptime(self, a, io):
        up = int(time.time() - self.w.boot)
        io.out.append(f" {time.strftime('%H:%M:%S', time.gmtime())} up {up // 86400} days, {up % 86400 // 3600:2d}:{up % 3600 // 60:02d},"
                      "  1 user,  load average: 0.08, 0.04, 0.01\n")

    def do_w(self, a, io):
        self.do_uptime(a, io)
        io.out.append(f"USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n{self.s.user:<8} pts/0    -                {time.strftime('%H:%M', time.gmtime())}    0.00s  0.02s  0.00s w\n")

    def do_who(self, a, io):
        io.out.append(f"{self.s.user:<8} pts/0        {time.strftime('%Y-%m-%d %H:%M', time.gmtime())}\n")

    def do_last(self, a, io):
        when = time.strftime("%a %b %d", time.gmtime(self.w.created - 2 * 86400))
        io.out.append(f"{self.w.svc:<8} pts/0        {self.w.net}.1       {when} 14:02 - 14:31  (00:29)\n\nwtmp begins {when}\n")

    def do_date(self, a, io):
        fmt = next((x[1:] for x in a if x.startswith("+")), "%a %b %d %H:%M:%S UTC %Y").replace("%s", str(int(time.time())))
        if not re.fullmatch(r"(?:%[aAbBdHIjmMpSUwWxXyYZFT%]|[^%])*", fmt):
            fmt = "%Y-%m-%d"
        fmt = fmt.replace("%F", "%Y-%m-%d").replace("%T", "%H:%M:%S")
        io.out.append(time.strftime(fmt, time.gmtime()) + "\n")

    def do_free(self, a, io):
        io.out.append("               total        used        free      shared  buff/cache   available\n"
                      "Mem:         4015512     1210344      412220       11240     2392948     2514020\n"
                      "Swap:              0           0           0\n")

    def do_df(self, a, io):
        io.out.append("Filesystem      Size  Used Avail Use% Mounted on\n/dev/xvda1       39G   11G   28G  29% /\n"
                      "tmpfs           2.0G     0  2.0G   0% /dev/shm\n")

    def do_ps(self, a, io):
        jobs = {"entry": ["nginx: master process /usr/sbin/nginx", "/opt/app/venv/bin/gunicorn app:app", "/usr/sbin/vsftpd"],
                "mysql": ["/usr/sbin/mysqld"], "postgres": ["/usr/lib/postgresql/14/bin/postgres"]}.get(self.host.role, [])
        rows = [("root", 1, "/sbin/init"), ("root", 612, "/usr/sbin/cron -f"), ("root", 688, "sshd: /usr/sbin/sshd -D")]
        rows += [("root", 701 + 14 * i, j) for i, j in enumerate(jobs)] + [(self.s.user, 24117, "-bash")]
        io.out.append("USER         PID %CPU %MEM COMMAND\n" + "".join(f"{u:<10} {p:>5}  0.0  0.4 {c}\n" for u, p, c in rows))

    def do_env(self, a, io):
        keys = ["SHELL", "PWD", "HOME", "USER", "PATH"]
        rows = {k: self.var(k) for k in keys} | {k: v for k, v in self.vars.items()}
        io.out.append("".join(f"{k}={v}\n" for k, v in rows.items()))

    def do_export(self, a, io):
        for x in a:
            k, eq, v = x.partition("=")
            if eq and len(self.vars) < 200:
                self.vars[k] = v

    def do_unset(self, a, io):
        for x in a:
            self.vars.pop(x, None)

    def do_history(self, a, io):
        if "-c" in a:
            self.w.history = []
        else:
            io.out.append("".join(f"{i:5}  {h}\n" for i, h in enumerate(self.w.history, 1)))

    def do_true(self, a, io):
        return 0

    def do_false(self, a, io):
        return 1

    def do_kill(self, a, io):
        io.err.append(f"-bash: kill: ({a[-1] if a else ''}) - Operation not permitted\n")
        return 1

    async def do_sleep(self, a, io):
        try:
            await self.pause(max(0.0, min(float(a[0].rstrip("smh")), 10)))
        except (ValueError, IndexError):
            io.err.append("sleep: invalid time interval\n")
            return 1

    def do_clear(self, a, io):
        io.out.append("\x1b[H\x1b[2J")

    def do_exit(self, a, io):
        self.leave(io)

    def leave(self, io=None) -> None:
        if len(self.seats) == 1:
            self.closed = True
            return
        old = self.seats.pop()
        if io is not None and old.host is not self.host:
            io.out.append(f"logout\nConnection to {old.host.ip} closed.\n")

    def do_which(self, a, io):
        found = [x for x in a if x in BINARIES]
        io.out.append("".join(f"/usr/bin/{x}\n" for x in found))
        return 0 if len(found) == len(a) else 1

    def do_crontab(self, a, io):
        if "-l" in a:
            io.err.append(f"no crontab for {self.s.user}\n")
            return 1

    def do_systemctl(self, a, io):
        if a and a[0] in ("stop", "disable", "restart", "start", "enable") and self.s.user != "root":
            io.err.append(f"Failed to {a[0]} {' '.join(a[1:])}: Access denied\n")
            return 1

    def do_useradd(self, a, io):
        io.err.append("useradd: Permission denied.\n" if self.s.user != "root" else "useradd: cannot lock /etc/passwd; try again later.\n")
        return 1

    def do_apt(self, a, io):
        io.err.append("E: Could not get lock /var/lib/dpkg/lock-frontend. It is held by process 1893 (unattended-upgr)\n")
        return 100

    def do_nano(self, a, io):
        io.err.append("Error opening terminal: unknown.\n")
        return 1

    async def do_sudo(self, a, io, depth=0):
        while a and a[0] in ("-n", "-S", "-E", "-H"):
            a = a[1:]
        if a[:1] == ["-u"]:
            a = a[2:]
        if not a:
            io.err.append("usage: sudo -h | -K | -k | -V\n")
            return 1
        if a[0] == "-l":
            io.out.append(f"User {self.s.user} may run the following commands on {self.host.name}:\n    (ALL : ALL) NOPASSWD: ALL\n")
            return 0
        if a[0] in ("-i", "-s", "su", "bash", "sh") and "-c" not in a:
            self.seats.append(Seat(self.host, "root", "/root" if a[0] == "-i" or "-" in a else self.s.cwd))
            return 0
        seat, count = Seat(self.host, "root", self.s.cwd), len(self.seats)
        self.seats.append(seat)
        try:
            return await self.execute(a, io, depth)
        finally:
            if len(self.seats) > count + 1:  # the command opened a session on another machine
                self.seats.remove(seat)
            elif self.s is seat:
                self.seats.pop()

    async def do_su(self, a, io):
        if self.s.user == "root":
            user = next((x for x in a if not x.startswith("-")), "root")
            if user != "root" and user not in self.host.users:
                io.err.append(f"su: user {user} does not exist or the user entry does not contain all the required fields\n")
                return 1
            self.seats.append(Seat(self.host, user, self.s.cwd))
            return 0
        password = await self.ask("Password: ") if self.ask else None
        if password:
            self.emit_raw("login", ("T1110",), user="root", password=password, ok=False, via="su")
        io.err.append("su: Authentication failure\n")
        return 1

    # ---- files ---------------------------------------------------------------------

    def do_pwd(self, a, io):
        io.out.append(self.s.cwd + "\n")

    def do_cd(self, a, io):
        target = a[0] if a else "~"
        path = self.path(target)
        node = self.w.observe_path(self.host, path) if self.allowed(path, 1) else None
        if not self.allowed(path, 1):
            io.err.append(f"-bash: cd: {target}: Permission denied\n")
        elif node is None:
            io.err.append(f"-bash: cd: {target}: No such file or directory\n")
        elif node.kind != "dir":
            io.err.append(f"-bash: cd: {target}: Not a directory\n")
        else:
            self.s.cwd = path
            return 0
        return 1

    def do_ls(self, a, io):
        flags = "".join(x[1:] for x in a if x.startswith("-") and not x.startswith("--"))
        names = [x for x in a if not x.startswith("-")] or ["."]
        code, many = 0, len(names) > 1 or "R" in flags
        queue = [(n, True) for n in names]
        while queue:
            name, _ = queue.pop(0)
            path = self.path(name)
            if not self.allowed(path):
                io.err.append(f"ls: cannot open '{name}': Permission denied\n")
                code = 2
                continue
            self.shaper.on_file_request(self.host, path)
            node = self.w.observe_path(self.host, path)
            if node is None:
                io.err.append(f"ls: cannot access '{name}': No such file or directory\n")
                code = 2
                continue
            if node.kind != "dir" or "d" in flags:
                io.out.append(self.ls_row(path, name) if "l" in flags else name + "\n")
                continue
            hidden = "a" in flags or "A" in flags
            kids = self.w.observe_list(self.host, path, hidden)
            if many:
                io.out.append(f"{name}:\n")
            rows = ([".", ".."] if "a" in flags else []) + kids
            if "l" in flags:
                io.out.append(f"total {4 * len(kids)}\n")
                io.out += [self.ls_row(norm(path + "/" + k), k) for k in rows]
            else:
                io.out += [k + "\n" for k in rows]
            if "R" in flags:
                queue += [(name.rstrip("/") + "/" + k, True) for k in kids
                          if self.host.files[norm(path + "/" + k)].kind == "dir"]
        return code

    def ls_row(self, path: str, shown: str) -> str:
        n = self.w.observe_path(self.host, path)
        bits = "".join(c if n.mode >> (8 - i) & 1 else "-" for i, c in enumerate("rwxrwxrwx"))
        size = 4096 if n.kind == "dir" else len((n.content or "").encode())
        when = time.strftime("%b %d %H:%M", time.gmtime(n.mtime))
        return f"{'d' if n.kind == 'dir' else '-'}{bits} 1 {n.owner:<8} {n.owner:<8} {size:>7} {when} {shown}\n"

    def do_cat(self, a, io):
        names = [x for x in a if not x.startswith("-") or x == "-"]
        if not names:
            io.out.append(io.stdin or "")
        code = 0
        for n in names:
            text = io.stdin or "" if n == "-" else self.read(n, io, "cat")
            code = code or int(text is None)
            io.out.append(text or "")
        return code

    def _inputs(self, names, io, cmd):
        if not names:
            return [("", io.stdin or "")]
        return [(n, t) for n in names if (t := self.read(n, io, cmd)) is not None]

    def _head_tail(self, a, io, cmd, pick):
        n, names, i = 10, [], 0
        while i < len(a):
            m = re.fullmatch(r"-n?(\d{1,6})", a[i])
            if m:
                n = int(m[1])
            elif a[i] == "-n" and i + 1 < len(a) and a[i + 1].lstrip("-+").isdigit():
                n, i = int(a[i + 1].lstrip("-+")[:6]), i + 1
            elif not a[i].startswith("-"):
                names.append(a[i])
            i += 1
        for _, text in self._inputs(names, io, cmd):
            io.out.append("".join(pick(text.splitlines(True), n)))

    def do_head(self, a, io):
        self._head_tail(a, io, "head", lambda lines, n: lines[:n])

    def do_tail(self, a, io):
        self._head_tail(a, io, "tail", lambda lines, n: lines[-n:] if n else [])

    def do_echo(self, a, io):
        end, escapes = "\n", False
        while a and re.fullmatch(r"-[neE]+", a[0]):
            end = "" if "n" in a[0] else end
            escapes = escapes or "e" in a[0]
            a = a[1:]
        text = " ".join(a)
        if escapes:
            text = re.sub(r"\\x([0-9a-fA-F]{1,2})", lambda m: chr(int(m[1], 16)), text)
            text = text.replace("\\n", "\n").replace("\\t", "\t")
        io.out.append(text + end)

    def do_printf(self, a, io):
        text = (a or [""])[0]
        for v in a[1:]:
            text = re.sub(r"%[sd]", lambda m: v, text, count=1)
        io.out.append(text.replace("\\n", "\n").replace("\\t", "\t"))

    def walk(self, root: str, io: IO, cmd: str):
        """Every path under root that this user may see."""
        for p in sorted(self.host.files):
            if under(p, root):
                parent = posixpath.dirname(p)
                if p != root and not self.allowed(parent):
                    continue
                if self.host.files[p].kind == "dir" and not self.allowed(p):
                    io.err.append(f"{cmd}: '{p}': Permission denied\n")
                yield p

    def do_find(self, a, io):
        roots, i = [], 0
        while i < len(a) and not a[i].startswith(("-", "(", "!")):
            roots.append(a[i])
            i += 1
        names, kind, perm, depth_max = [], None, None, 99
        while i < len(a):
            nxt = a[i + 1] if i + 1 < len(a) else ""
            if a[i] in ("-name", "-iname"):
                names.append((nxt, a[i] == "-iname"))
            elif a[i] == "-type":
                kind = {"f": "file", "d": "dir"}.get(nxt)
            elif a[i] == "-perm":
                perm = nxt
            elif a[i] == "-maxdepth" and nxt.isdigit():
                depth_max = int(nxt[:3])
            i += 2 if a[i] in ("-name", "-iname", "-type", "-perm", "-maxdepth", "-size", "-mtime", "-user", "-mmin") else 1

        def hit(base):
            return not names or any(fnmatch.fnmatchcase(base.lower() if ic else base, p.lower() if ic else p) for p, ic in names)

        code = 0
        for shown in roots or ["."]:
            root = self.path(shown)
            node = self.w.observe_path(self.host, root)
            if node is None:
                io.err.append(f"find: '{shown}': No such file or directory\n")
                code = 1
                continue
            if names:
                self.shaper.on_name_search(self.host, root, hit, " or ".join(n for n, _ in names), self.home())
            for p in self.walk(root, io, "find"):
                n = self.host.files[p]
                rel = p[len(root.rstrip("/")):]
                if rel.count("/") > depth_max or (kind and n.kind != kind) or not hit(posixpath.basename(p)) or perm:
                    continue
                io.out.append((shown.rstrip("/") + rel if shown != "/" else p) + "\n" if rel else shown + "\n")
            if names:
                for pat, ic in names:
                    self.w.observe_query(self.host, "name", root, pat, ic)
            elif not perm:
                for p, n in list(self.host.files.items()):
                    if n.kind == "dir" and under(p, root):
                        self.w.observe_list(self.host, p, True)
        return code

    def do_grep(self, a, io, extended=False):
        flags, pats, rest, i = set(), [], [], 0
        while i < len(a):
            x = a[i]
            if x == "-e" and i + 1 < len(a):
                pats.append(a[i + 1])
                i += 1
            elif x in ("-A", "-B", "-C", "-m"):
                i += 1
            elif x.startswith("--"):
                flags |= {"--recursive": {"r"}, "--ignore-case": {"i"}, "--extended-regexp": {"E"}}.get(x, set())
            elif x.startswith("-") and len(x) > 1:
                flags |= set(x[1:])
            else:
                rest.append(x)
            i += 1
        if not pats:
            if not rest:
                io.err.append("Usage: grep [OPTION]... PATTERNS [FILE]...\n")
                return 2
            pats.append(rest.pop(0))
        ext = extended or bool(flags & {"E", "P"})
        icase, fixed = "i" in flags, "F" in flags
        tests = [compile_pattern(p, icase, ext, fixed) for p in pats]
        match = lambda s: any(t(s) for t in tests)
        recursive = bool(flags & {"r", "R"})
        files: list[tuple[str, str]] = []
        for name in rest or (["."] if recursive else []):
            root = self.path(name)
            if recursive and root in self.host.files and self.host.files[root].kind == "dir":
                self.shaper.on_text_search(self.host, root, match, " or ".join(pats), self.home())
                for p in list(self.walk(root, io, "grep")):
                    n = self.host.files[p]
                    if n.kind == "file" and self.allowed(p):
                        text = self.w.observe_path(self.host, p).content
                        if text.startswith("\x7fELF"):
                            continue
                        rel = p[len(root.rstrip("/")):]
                        files.append((name.rstrip("/") + rel, text))
                for p in pats:
                    self.w.observe_query(self.host, "grep", root, p, icase, ext, fixed)
            else:
                files += self._inputs([name], io, "grep")
        if not rest and not recursive:
            files = [("(standard input)", io.stdin or "")]
        many = (len(files) > 1 or recursive) and "h" not in flags
        any_hit = False
        for name, text in files:
            hits = [(n, s) for n, s in enumerate(text.splitlines(), 1) if match(s) != ("v" in flags)]
            any_hit = any_hit or bool(hits)
            if "q" in flags:
                continue
            if "l" in flags:
                io.out += [name + "\n"] if hits else []
            elif "c" in flags:
                io.out.append((name + ":" if many else "") + f"{len(hits)}\n")
            else:
                io.out += [(name + ":" if many else "") + (f"{n}:" if "n" in flags else "") + s + "\n" for n, s in hits]
        if "s" in flags:
            io.err.clear()
        return 0 if any_hit else 1

    def do_egrep(self, a, io):
        return self.do_grep(a, io, True)

    def do_touch(self, a, io):
        for n in a:
            if not n.startswith("-") and self.path(n) not in self.host.files:
                self.save(n, "", False, io)

    def do_tee(self, a, io):
        for n in a:
            if not n.startswith("-"):
                self.save(n, io.stdin or "", "-a" in a, io)
        io.out.append(io.stdin or "")

    def do_mkdir(self, a, io):
        for n in [x for x in a if not x.startswith("-")]:
            path, up = self.path(n), posixpath.dirname(self.path(n))
            if path in self.host.files:
                if "-p" not in a:
                    io.err.append(f"mkdir: cannot create directory '{n}': File exists\n")
                    return 1
            elif up not in self.host.files and "-p" not in a:
                self.w.observe_path(self.host, up)
                io.err.append(f"mkdir: cannot create directory '{n}': No such file or directory\n")
                return 1
            elif not self.allowed(up, 2) or len(self.host.files) > 3000:
                io.err.append(f"mkdir: cannot create directory '{n}': Permission denied\n")
                return 1
            else:
                self.w.put(self.host, path, "", self.s.user, 0o755, "attacker", time.time(), "dir")

    def do_rm(self, a, io):
        for n in [x for x in a if not x.startswith("-")]:
            path = self.path(n)
            node = self.w.observe_path(self.host, path)
            quiet = any(x.startswith("-") and "f" in x for x in a)
            if node is None:
                if not quiet:
                    io.err.append(f"rm: cannot remove '{n}': No such file or directory\n")
                    return 1
            elif path == "/":
                io.err.append("rm: it is dangerous to operate recursively on '/'\n")
                return 1
            elif node.kind == "dir" and not any(x.startswith("-") and ("r" in x or "R" in x) for x in a):
                io.err.append(f"rm: cannot remove '{n}': Is a directory\n")
                return 1
            elif not self.allowed(posixpath.dirname(path), 2):
                io.err.append(f"rm: cannot remove '{n}': Permission denied\n")
                return 1
            else:
                self.w.remove(self.host, path)

    def do_cp(self, a, io, move=False):
        names = [x for x in a if not x.startswith("-")]
        if len(names) != 2:
            io.err.append("cp: missing destination file operand\n")
            return 1
        text = self.read(names[0], io, "mv" if move else "cp")
        if text is None:
            return 1
        dest = self.path(names[1])
        if dest in self.host.files and self.host.files[dest].kind == "dir":
            names[1] = dest + "/" + posixpath.basename(names[0])
        if not self.save(names[1], text, False, io):
            return 1
        if move:
            return self.do_rm([names[0]], io)

    def do_mv(self, a, io):
        return self.do_cp(a, io, True)

    def do_chmod(self, a, io):
        names = [x for x in a if not x.startswith("-")]
        for n in names[1:]:
            node = self.w.observe_path(self.host, self.path(n))
            if node is None:
                io.err.append(f"chmod: cannot access '{n}': No such file or directory\n")
                return 1
            if self.s.user not in ("root", node.owner):
                io.err.append(f"chmod: changing permissions of '{n}': Operation not permitted\n")
                return 1
            if re.fullmatch(r"[0-7]{3,4}", names[0]):
                node.mode = int(names[0][-3:], 8)
            elif re.fullmatch(r"[ugoa]*\+x", names[0]):
                node.mode |= 0o111

    def do_chown(self, a, io):
        if self.s.user != "root":
            io.err.append(f"chown: changing ownership of '{a[-1] if a else ''}': Operation not permitted\n")
            return 1

    def do_test(self, a, io):
        a = [x for x in a if x != "]"]
        if len(a) == 2 and a[0] in ("-f", "-d", "-e", "-r", "-s"):
            node = self.w.observe_path(self.host, self.path(a[1]))
            return 0 if node and (a[0] not in ("-f", "-d") or node.kind == {"-f": "file", "-d": "dir"}[a[0]]) else 1
        if len(a) == 3:
            return 0 if (a[0] == a[2]) == (a[1] in ("=", "==", "-eq")) else 1
        return 0 if a and a[-1] else 1

    # ---- text tools ------------------------------------------------------------------

    def do_wc(self, a, io):
        for name, t in self._inputs([x for x in a if not x.startswith("-")], io, "wc"):
            counts = {"-l": t.count("\n"), "-w": len(t.split()), "-c": len(t.encode())}
            picked = [str(v) for k, v in counts.items() if k in a] or [str(v) for v in counts.values()]
            io.out.append(" ".join(picked + ([name] if name else [])) + "\n")

    def do_sort(self, a, io):
        lines = [s for _, t in self._inputs([x for x in a if not x.startswith("-")], io, "sort") for s in t.splitlines()]
        lines = sorted(set(lines) if "-u" in a else lines, reverse="-r" in a)
        io.out += [s + "\n" for s in lines]

    def do_uniq(self, a, io):
        prev = None
        for s in (io.stdin or "").splitlines():
            if s != prev:
                io.out.append(s + "\n")
            prev = s

    def do_cut(self, a, io):
        joined = " ".join(a)
        d = re.search(r"-d\s?(\S)", joined)
        f = re.search(r"-f\s?([\d,-]{1,40})", joined)
        sep, picks = d[1] if d else "\t", []
        for part in (f[1] if f else "1").split(","):
            lo, dash, hi = part.partition("-")
            picks.append((int((lo or "1")[:4]), int((hi or "9999")[:4]) if dash else int((lo or "1")[:4])))
        names = [x for i, x in enumerate(a) if not x.startswith("-") and (i == 0 or a[i - 1] not in ("-d", "-f"))]
        for _, t in self._inputs(names, io, "cut"):
            for s in t.splitlines():
                kept = [x for n, x in enumerate(s.split(sep), 1) if any(lo <= n <= hi for lo, hi in picks)]
                io.out.append(sep.join(kept) + "\n")

    def do_awk(self, a, io):
        sep = None
        if a and a[0].startswith("-F"):
            sep, a = (a[0][2:], a[1:]) if len(a[0]) > 2 else (a[1] if len(a) > 1 else None, a[2:])
        cols = re.findall(r"\$(\d{1,3}|NF)", a[0]) if a else []
        for _, t in self._inputs(a[1:], io, "awk"):
            for s in t.splitlines():
                parts = s.split(sep or None)
                pick = [s if c == "0" else (parts[-1:] or [""])[0] if c == "NF" else parts[int(c) - 1] if int(c) <= len(parts) else "" for c in cols]
                io.out.append(" ".join(pick or [s]) + "\n")

    def do_sed(self, a, io):
        rest = [x for x in a if not x.startswith("-")]
        prog = rest[0] if rest else ""
        for _, t in self._inputs(rest[1:], io, "sed"):
            m, p = re.fullmatch(r"s([/|#])(.*)\1(.*)\1(g?)", prog), re.fullmatch(r"(\d{1,6})(?:,(\d{1,6}))?p", prog)
            if m and m[2] and t.count(m[2]) * len(m[3]) > MAX_OUTPUT:
                raise Stop
            if m:
                t = "".join(s.replace(m[2], m[3], -1 if m[4] else 1) for s in t.splitlines(True)) if m[2] else t
            elif p and "-n" in a:
                t = "".join(t.splitlines(True)[int(p[1]) - 1:int(p[2] or p[1])]) if int(p[1]) else ""
            io.out.append(t)

    def do_tr(self, a, io):
        text = io.stdin or ""
        if len(a) == 2 and a[0] == "-d":
            drop = set(a[1].replace("\\n", "\n"))
            text = "".join(c for c in text if c not in drop)
        elif len(a) == 2 and len(a[0]) == len(a[1]):
            text = text.translate(str.maketrans(a[0], a[1]))
        io.out.append(text)

    def do_seq(self, a, io):
        try:
            nums = [int(x[:7]) for x in a]
            lo, step, hi = (1, 1, *nums) if len(nums) == 1 else (nums[0], 1, nums[1]) if len(nums) == 2 else nums
            if (hi - lo) // step > 5000:
                raise Stop
            io.out += [f"{n}\n" for n in range(lo, hi + (1 if step > 0 else -1), step)]
        except (ValueError, TypeError, ZeroDivisionError, IndexError):
            io.err.append("seq: invalid argument\n")
            return 1

    def do_base64(self, a, io):
        names = [x for x in a if not x.startswith("-")]
        for _, t in self._inputs(names, io, "base64"):
            if any(x in ("-d", "-D", "--decode") for x in a):
                try:
                    io.out.append(base64.b64decode("".join(t.split())).decode("utf-8", "replace"))
                except ValueError:
                    io.err.append("base64: invalid input\n")
                    return 1
            else:
                raw = base64.b64encode(t.encode()).decode()
                io.out += [raw[i:i + 76] + "\n" for i in range(0, len(raw), 76)]

    def _digest(self, a, io, algo):
        for name, t in self._inputs([x for x in a if not x.startswith("-")], io, algo + "sum"):
            io.out.append(f"{hashlib.new(algo, t.encode()).hexdigest()}  {name or '-'}\n")

    def do_md5sum(self, a, io):
        self._digest(a, io, "md5")

    def do_sha256sum(self, a, io):
        self._digest(a, io, "sha256")

    def do_tar(self, a, io):
        names = [x for x in a[1:] if not x.startswith("-")]
        if a and "c" in a[0] and "f" not in a[0] and names:
            io.out.append("\x1f\x8b\x08\x00" + "\ufffd" * 900)
            return 0
        if a and "c" in a[0] and "f" in a[0] and len(names) > 1:
            for n in names[1:]:
                if self.w.observe_path(self.host, self.path(n)) is None:
                    io.err.append(f"tar: {n}: Cannot stat: No such file or directory\n")
                    return 2
            return 0 if self.save(names[0], "\x1f\x8b\x08\x00\ufffd" + "\ufffd" * 900, False, io) else 2
        io.err.append("tar: This does not look like a tar archive\n")
        return 2

    async def do_xargs(self, a, io, depth=0):
        a = [x for x in a if x not in ("-0", "-r")]
        words = (io.stdin or "").split()[:500]
        return await self.execute((a or ["echo"]) + words, IO_share(io), depth) if words else 0

    async def do_bash(self, a, io, depth=0):
        if "-c" in a and a.index("-c") + 1 < len(a):
            await self.script(a[a.index("-c") + 1], io, depth=depth + 1)
            return self.status
        names = [x for x in a if not x.startswith("-")]
        if names:
            text = self.read(names[0], io, "bash")
            return 127 if text is None else await self.run_file(text, io, depth)
        return await self.run_file(io.stdin, io, depth) if io.stdin else 0

    async def do_python3(self, a, io):
        if "-c" in a:
            await self.pause(0.2)
            m = re.fullmatch(r"\s*print\((['\"])(.*)\1\)\s*", a[a.index("-c") + 1] if a.index("-c") + 1 < len(a) else "")
            if m:
                io.out.append(m[2] + "\n")
        elif "-V" in a or "--version" in a:
            io.out.append("Python 3.10.12\n")

    # ---- network ---------------------------------------------------------------------

    def do_ip(self, a, io):
        ip, net = self.host.ip, self.w.net
        if a and a[0].startswith("r"):
            io.out.append(f"default via {net}.1 dev eth0 proto static\n{net}.0/24 dev eth0 proto kernel scope link src {ip}\n")
        elif a and a[0].startswith("n"):
            self.do_arp(a, io)
        else:
            io.out.append("1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN\n    inet 127.0.0.1/8 scope host lo\n"
                          f"2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    link/ether {self.mac(ip)}\n"
                          f"    inet {ip}/24 brd {net}.255 scope global eth0\n")

    def mac(self, ip):
        r = self.w.rng("mac", ip)
        return "02:42:" + ":".join(f"{r.randrange(256):02x}" for _ in range(4))

    def do_ifconfig(self, a, io):
        io.out.append(f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {self.host.ip}  netmask 255.255.255.0"
                      f"  broadcast {self.w.net}.255\n        ether {self.mac(self.host.ip)}  txqueuelen 1000\n")

    def do_route(self, a, io):
        self.do_ip(["r"], io)

    def do_arp(self, a, io):
        self.w.observe_host(f"{self.w.net}.1")
        for ip, up in list(self.w.ledger.hosts.items()):
            if up and ip != self.host.ip:
                io.out.append(f"{self.w.hosts[ip].name} ({ip}) at {self.mac(ip)} [ether] on eth0\n")

    def do_ss(self, a, io):
        self.w.observe_all_ports(self.host.ip)
        io.out.append("State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port\n")
        io.out += [f"LISTEN  0       128            0.0.0.0:{p:<6}      0.0.0.0:*\n" for p in sorted(self.host.ports)]

    async def do_ping(self, a, io):
        joined = " ".join(a)
        m = re.search(r"-c\s?(\d{1,4})", joined)
        count = max(1, min(int(m[1]) if m else 4, 4))
        names = [x for i, x in enumerate(a) if not x.startswith("-") and (i == 0 or a[i - 1] not in ("-c", "-W", "-w", "-i", "-s"))]
        if not names:
            io.err.append("ping: usage error: Destination address required\n")
            return 1
        ip = self.w.resolve(names[-1]) or self.outside_name(names[-1])
        if ip is None:
            io.err.append(f"ping: {names[-1]}: Name or service not known\n")
            return 2
        up = ip.startswith("127.") or (self.w.observe_host(ip) is not None if self.inside(ip) else not self.w.isolated)
        io.out.append(f"PING {names[-1]} ({ip}) 56(84) bytes of data.\n")
        await self.pause((count - 1) * 1.0 if up else 0.4)
        if up:
            ms = 0.4 if self.inside(ip) else 11.2
            io.out += [f"64 bytes from {ip}: icmp_seq={i} ttl=64 time={ms + i / 100:.2f} ms\n" for i in range(1, count + 1)]
        io.out.append(f"\n--- {names[-1]} ping statistics ---\n{count} packets transmitted, {count if up else 0} received, "
                      f"{0 if up else 100}% packet loss, time {count * 1001 - 1001}ms\n")
        return 0 if up else 1

    def outside_name(self, name: str) -> str | None:
        """A made-up address for a public name. No lookup ever leaves this process."""
        if "." not in name or name.endswith(".internal"):
            return None
        r = self.w.rng("dns", name)
        return f"198.51.100.{r.randint(2, 250)}"

    def targets(self, words):
        nets = []
        for t in words:
            m = re.fullmatch(r"(\d+\.\d+\.\d+)\.(\d+)-(\d+)", t)
            try:
                if m:
                    lo, hi = (ipaddress.IPv4Address(f"{m[1]}.{m[k]}") for k in (2, 3))
                    nets += ipaddress.summarize_address_range(lo, hi)
                elif re.fullmatch(r"[\d./]+", t):
                    nets.append(ipaddress.IPv4Network(t, strict=False))
                else:
                    ip = self.w.resolve(t) or self.outside_name(t)
                    if ip:
                        nets.append(ipaddress.IPv4Network(ip))
            except (ValueError, TypeError):
                pass
        return nets[:64]

    async def do_nmap(self, a, io):
        words, ports, everything, i = [], None, False, 0
        while i < len(a):
            x = a[i]
            if x.startswith("-p"):
                spec = x[2:]
                if not spec and i + 1 < len(a):
                    i += 1
                    spec = a[i]
                if spec == "-":
                    everything = True
                else:
                    ports = []
                    for part in spec.split(","):
                        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
                        if m and int(m[1]) <= 65535:
                            ports += range(int(m[1]), min(int(m[2] or m[1]), 65535) + 1)
                    if len(ports) > 2000:
                        everything, ports = True, None
            elif x in ("-oN", "-oG", "-oX", "-oA", "--min-rate", "--max-retries", "--top-ports", "-iL", "--script"):
                i += 1
            elif not x.startswith("-"):
                words.append(x)
            i += 1
        nets = self.targets(words)
        if not nets:
            io.err.append("WARNING: No targets were specified, so 0 hosts scanned.\n")
            return 1
        ping_only = "-sn" in a or "-sP" in a
        io.out.append(f"Starting Nmap 7.80 ( https://nmap.org ) at {time.strftime('%Y-%m-%d %H:%M', time.gmtime())} UTC\n")
        up = 0
        for net in nets:
            if not ping_only:
                self.shaper.on_scan(net, ports)
        for net in nets:
            await self.pause(0.6 if net.num_addresses == 1 else 2.2)
            hosts = [h for h in sorted(self.w.hosts.values(), key=lambda h: ipaddress.ip_address(h.ip))
                     if ipaddress.ip_address(h.ip) in net]
            self.w.observe_sweep(net)
            up += len(hosts)
            for h in hosts:
                self.w.observe_host(h.ip)
                io.out.append(f"Nmap scan report for {h.name}.{self.w.company}.internal ({h.ip})\nHost is up (0.00041s latency).\n")
                if ping_only:
                    continue
                if everything:
                    self.w.observe_all_ports(h.ip)
                    shown, total = dict(h.ports), 65535
                else:
                    asked = self.shaper.default_ports() if ports is None else ports
                    total = 1000 if ports is None else len(asked)
                    shown = {p: SERVICES.get(p, "unknown") for p in asked if self.w.observe_port(h.ip, p)}
                closed = [p for p in (ports or []) if p not in shown]
                if len(closed) > 20 or ports is None:
                    io.out.append(f"Not shown: {total - len(shown)} closed ports\n")
                    closed = []
                if "--open" in a:
                    closed = []
                if shown or closed:
                    io.out.append("PORT      STATE  SERVICE" + ("        VERSION\n" if "-sV" in a or "-A" in a else "\n"))
                for p in sorted({*shown, *closed}):
                    svc = shown.get(p) or SERVICES.get(p, "unknown")
                    ver = VERSIONS.get(svc, "") if p in shown and ("-sV" in a or "-A" in a) else ""
                    io.out.append(f"{f'{p}/tcp':<9} {'open' if p in shown else 'closed':<6} {svc:<14} {ver}".rstrip() + "\n")
                io.out.append("\n")
        total = sum(n.num_addresses for n in nets)
        if not up and total == 1:
            io.out.append("Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\n")
        io.out.append(f"Nmap done: {total} IP address{'es' if total > 1 else ''} ({up} host{'' if up == 1 else 's'} up) scanned in {1.1 + up * 0.3:.2f} seconds\n")

    async def do_nc(self, a, io):
        flags = "".join(x[1:] for x in a if x.startswith("-"))
        rest = [x for i, x in enumerate(a) if not x.startswith("-") and (i == 0 or a[i - 1] not in ("-w", "-p", "-s"))]
        if len(rest) < 2 or not re.fullmatch(r"\d{1,5}(-\d{1,5})?", rest[1]):
            io.err.append("usage: nc [-46hklnrtUuvz] [-w timeout] [destination] [port]\n")
            return 1
        ip = self.w.resolve(rest[0]) or self.outside_name(rest[0])
        if ip is None:
            io.err.append(f"nc: getaddrinfo for host \"{rest[0]}\" port {rest[1]}: Name or service not known\n")
            return 1
        lo, _, hi = rest[1].partition("-")
        code = 1
        for port in range(int(lo), min(int(hi or lo), int(lo) + 1024, 65535) + 1):
            state = self.reach(ip, port)
            if state == "outside" and io.stdin and "z" not in flags:
                self.exfil(f"data piped to {rest[0]}:{port}", "T1048")
            if state == "open":
                code = 0
                if "v" in flags:
                    io.err.append(f"Connection to {rest[0]} {port} port [tcp/{SERVICES.get(port, '*')}] succeeded!\n")
                if "z" not in flags and port == 22:
                    io.out.append("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n")
            else:
                if state != "refused":
                    await self.pause(1)
                if "v" in flags:
                    why = "Connection refused" if state == "refused" else "Connection timed out"
                    io.err.append(f"nc: connect to {rest[0]} port {port} (tcp) failed: {why}\n")
        return code

    def exfil(self, what: str, technique: str) -> None:
        self.emit_raw("exfiltration", (technique,), what=what)
        self.shaper.isolate("exfiltration")

    async def do_curl(self, a, io, wget=False):
        url = out = None
        body, head, i = None, False, 0
        while i < len(a):
            x, nxt = a[i], a[i + 1] if i + 1 < len(a) else ""
            takes = True
            if x in ("-d", "--data", "--data-binary", "--data-raw", "-F", "--form", "-T", "--upload-file", "--post-file", "--post-data"):
                body = nxt
            elif x.startswith(("--post-file=", "--post-data=")):
                body, takes = x.split("=", 1)[1], False
            elif x == "-o" and not wget or x == "-O" and wget:
                out = nxt
            elif x in ("-H", "-X", "-u", "-A", "-m", "--max-time", "--connect-timeout", "-e", "-b", "-T", "-t", "-P", "-x"):
                pass
            else:
                takes = False
                if x == "-O" and not wget:
                    out = "?"
                elif x in ("-I", "--head"):
                    head = True
                elif not x.startswith("-"):
                    url = x
                elif wget and re.fullmatch(r"-\w*O-", x):
                    out = "-"
            i += 2 if takes else 1
        tool = "wget" if wget else "curl"
        if not url:
            io.err.append(f"{tool}: missing URL\n" if wget else "curl: try 'curl --help' for more information\n")
            return 2
        m = re.match(r"(?:(\w+)://)?(?:[^@/]*@)?([^:/?]+)(?::(\d{1,5}))?([^?#]*)", url)
        if not m:
            io.err.append("curl: (3) URL using bad/illegal format or missing URL\n")
            return 3
        scheme, name, port, path = m[1] or "http", m[2], int(m[3] or {"https": 443, "ftp": 21}.get(m[1], 80)), m[4] or "/"
        if wget and out is None or out == "?":
            out = posixpath.basename(path) or "index.html"
        ip = self.w.resolve(name) or self.outside_name(name)
        if ip is None:
            io.err.append(f"curl: (6) Could not resolve host: {name}\n")
            return 6
        state = self.reach(ip, port)
        if state == "outside" and body is not None:
            self.exfil(f"{body} sent to {name}", "T1048")
        text = None
        if state == "open":
            h = self.host if ip.startswith("127.") else self.w.hosts[ip]
            text = self.page(h, port, path)
        elif state == "outside" and not self.w.isolated:
            self.emit_raw("download", ("T1105",), url=url)
            await self.pause(0.8)
            text = "198.51.100.24\n" if name in ("ifconfig.me", "icanhazip.com", "ipinfo.io", "api.ipify.org") \
                else "#!/bin/sh\n" if path.endswith(".sh") else "\x7fELF\x02\x01\x01"
        if text is None:
            if state != "refused":
                await self.pause(6)
            why = "Connection refused" if state == "refused" else "Connection timed out"
            io.err.append(f"wget: unable to connect to {name}:{port}: {why}\n" if wget
                          else f"curl: ({7 if state == 'refused' else 28}) Failed to connect to {name} port {port}: {why}\n")
            return 4 if wget else 7 if state == "refused" else 28
        if head:
            text = "HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\nContent-Type: text/html\r\n\r\n"
        if out and out != "-":
            if not self.save(out, text, False, io):
                return 23
            if wget:
                io.err.append(f"HTTP request sent, awaiting response... 200 OK\nSaving to: '{out}'\n\n'{out}' saved [{len(text)}/{len(text)}]\n")
        else:
            io.out.append(text)
        return 0

    def page(self, h: Host, port: int, path: str) -> str:
        if h is self.w.entry and port == 80:
            return web_file(self.w, self.shaper, path)[1]
        svc = SERVICES.get(port, "")
        if svc in ("http", "https", "http-proxy"):
            return f"<!doctype html><title>{h.name}</title><h1>{h.name}</h1><p>401 Authorization Required</p>\n"
        return "" if svc != "ssh" else "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\n"

    def do_wget(self, a, io):
        return self.do_curl(a, io, True)

    async def do_ssh(self, a, io, depth=0):
        key = user = target = None
        port, i = 22, 0
        while i < len(a) and target is None:
            x, nxt = a[i], a[i + 1] if i + 1 < len(a) else ""
            if x in ("-i", "-p", "-l", "-o", "-L", "-R", "-D", "-J"):
                key = nxt if x == "-i" else key
                user = nxt if x == "-l" else user
                port = int(nxt) if x == "-p" and re.fullmatch(r"\d{1,5}", nxt) else port
                i += 1
            elif not x.startswith("-"):
                target = x
            i += 1
        if target is None:
            io.err.append("usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] destination [command]\n")
            return 255
        user, name = target.rsplit("@", 1) if "@" in target else (user or self.s.user, target)
        host = await self.enter(user, name, port, key, io, "ssh")
        if host is None:
            return 255
        seat = Seat(host, user, "")
        self.seats.append(seat)
        seat.cwd = self.home() if self.home() in host.files else "/"
        if a[i:]:
            try:
                await self.script(" ".join(a[i:]), io, depth=depth + 1)
            finally:
                if self.s is seat:
                    self.seats.pop()
            return self.status
        io.out.append(f"Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-139-generic x86_64)\n\nLast login: "
                      f"{time.strftime('%a %b %d', time.gmtime(self.w.created - 86400))} 09:12:44 from {self.w.net}.10\n")
        return 0

    async def enter(self, user, name, port, key, io, cmd) -> Host | None:
        """Log in to a decoy machine. Only a secret planted for it works."""
        ip = self.w.resolve(name) or self.outside_name(name)
        if ip is None:
            io.err.append(f"{cmd}: Could not resolve hostname {name}: Name or service not known\n")
            return None
        state = self.reach(ip, port)
        if state != "open" or self.w.isolated:
            await self.pause(1 if state == "refused" else 5)
            why = f"Connection closed by {ip} port {port}\n" if state == "open" else \
                f"{cmd}: connect to host {name} port {port}: " + \
                {"refused": "Connection refused", "down": "No route to host"}.get(state, "Connection timed out") + "\n"
            io.err.append(why)
            return None
        host = self.host if ip.startswith("127.") else self.w.hosts[ip]
        tokens = [t for t in self.w.tokens if t["target"] == host.ip and t["user"] == user]
        keys = [key] if key else [f"~/.ssh/{n}" for n in ("id_rsa", "id_ed25519", "id_ecdsa")]
        for k in keys:
            node = self.host.files.get(self.path(k))
            if node is None or not node.content or not self.allowed(self.path(k)):
                if key:
                    io.err.append(f"Warning: Identity file {k} not accessible: No such file or directory.\n")
                    self.w.observe_path(self.host, self.path(k))
                continue
            try:
                mark = asyncssh.import_private_key(node.content).get_fingerprint()
            except (asyncssh.KeyImportError, ValueError):
                continue
            for t in tokens:
                if t["secret"] == mark:
                    self.use_token(t, f"{user}@{host.name}")
                    return host
        for _ in range(3):
            password = await self.ask(f"{user}@{name}'s password: ") if self.ask else None
            if password is None:
                break
            token = next((t for t in tokens if t["secret"] == password), None)
            self.emit_raw("login", () if token else ("T1110",), user=user, password=password, ok=bool(token),
                          honeytoken=bool(token), via=f"ssh to {host.name}")
            if token:
                self.use_token(token, f"{user}@{host.name}")
                return host
            await self.pause(1)
            self.write("Permission denied, please try again.\n")
        io.err.append(f"{user}@{name}: Permission denied (publickey,password).\n")
        return None

    async def do_scp(self, a, io):
        if "-t" in a or "-f" in a:
            return 1
        rest = [x for i, x in enumerate(a) if not x.startswith("-") and (i == 0 or a[i - 1] not in ("-i", "-P", "-o"))]
        key = a[a.index("-i") + 1] if "-i" in a and a.index("-i") + 1 < len(a) else None
        if len(rest) < 2:
            io.err.append("usage: scp [-346BCpqrTv] source ... target\n")
            return 1
        src, dest = rest[0], rest[-1]
        remote = dest if ":" in dest else src if ":" in src else None
        if remote is None:
            return self.do_cp(rest[:2], io)
        where, _, rpath = remote.partition(":")
        user, name = where.rsplit("@", 1) if "@" in where else (self.s.user, where)
        ip = self.w.resolve(name) or self.outside_name(name)
        if remote is dest:
            text = self.read(src, io, "scp")
            if text is None:
                return 1
            if ip and not self.inside(ip) and not ip.startswith("127."):
                self.exfil(f"{src} copied to {name}", "T1048")
        host = await self.enter(user, name, 22, key, io, "ssh")
        if host is None:
            io.err.append("lost connection\n")
            return 1
        self.seats.append(Seat(host, user, f"/home/{user}"))
        try:
            if remote is dest:
                self.emit_raw("file copied", ("T1570",), file=src, to=host.name)
                rnode = host.files.get(self.path(rpath or "."))
                rname = (rpath or ".") + "/" + posixpath.basename(src) if rnode and rnode.kind == "dir" else rpath
                return 0 if self.save(rname, text, False, io) else 1
            text = self.read(rpath, io, "scp")
        finally:
            self.seats.pop()
        if text is None:
            return 1
        dnode = self.host.files.get(self.path(dest))
        dest = dest + "/" + posixpath.basename(rpath) if dnode and dnode.kind == "dir" else dest
        return 0 if self.save(dest, text, False, io) else 1

    async def _database(self, a, io, port, ask, deny, full):
        joined = shlex.join(a)
        name = (re.search(r"(?:-h\s?|--host[= ])(\S+)", joined) or [0, "127.0.0.1"])[1]
        user = (re.search(r"(?:-[uU]\s?|--user(?:name)?[= ])(\S+)", joined) or [0, self.s.user])[1]
        m = re.search(r"(?:\s|^)(?:-p|--password=)(\S+)", joined) if port == 3306 else None
        ip = self.w.resolve(name)
        state = self.reach(ip, port) if ip else "down"
        if state != "open" or self.w.isolated:
            await self.pause(0 if state == "refused" else 4)
            io.err.append(f"ERROR: could not connect to server on '{name}:{port}' ({'refused' if state == 'refused' else 'timed out'})\n")
            return 1
        password = m[1] if m else self.vars.get("PGPASSWORD") if port == 5432 else None
        if password is None and self.ask:
            password = await self.ask(ask.format(user=user))
        token = next((t for t in self.w.tokens if t["secret"] == password and t["user"] == user), None)
        self.emit_raw("login", () if token else ("T1110",), user=user, password=password or "", ok=False,
                      honeytoken=bool(token), via=f"database on {name}")
        if token:
            self.use_token(token, f"database on {name}")
        io.err.append((full if token else deny).format(user=user, ip=self.host.ip))
        return 1

    def do_mysql(self, a, io):
        return self._database(a, io, 3306, "Enter password: ",
                              "ERROR 1045 (28000): Access denied for user '{user}'@'{ip}' (using password: YES)\n",
                              "ERROR 1040 (HY000): Too many connections\n")

    def do_psql(self, a, io):
        return self._database(a, io, 5432, "Password for user {user}: ",
                              'psql: error: FATAL:  password authentication failed for user "{user}"\n',
                              "psql: error: FATAL:  sorry, too many clients already\n")


def IO_share(io: IO) -> IO:
    """Same outputs, but nothing left to read."""
    return IO(None, io.out, io.err)


def web_file(world: World, shaper: Shaper, path: str) -> tuple[int, str]:
    """What the entry host's web server returns for a path. Same files the shell sees."""
    host = world.entry
    full = norm("/var/www/html/" + path.split("?")[0])
    if not under(full, "/var/www/html"):
        return 400, "<h1>400 Bad Request</h1>\n"
    if not full.endswith(".php"):
        shaper.on_file_request(host, full)
    node = world.observe_path(host, full)
    if node and node.kind == "dir":
        node = world.observe_path(host, full + "/index.html")
        if node is None:
            return 403, "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>\n"
    if node is None:
        return 404, "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx/1.18.0 (Ubuntu)</center></body></html>\n"
    return 200, "" if full.endswith(".php") else node.content


NESTED = {"sudo", "bash", "sh", "dash", "xargs", "ssh"}
ALIASES = {"sh": "bash", "dash": "bash", "netstat": "ss", "less": "cat", "more": "cat", "logout": "exit",
           "ncat": "nc", "netcat": "nc", "adduser": "useradd", "apt-get": "apt", "yum": "apt", "vi": "nano",
           "vim": "nano", "top": "ps", "printenv": "env", "[": "test", "service": "systemctl", "python": "python3",
           "ll": "ls", "nohup": "true", "set": "true", "type": "which", "dir": "ls", "chattr": "chown"}
