"""The SSH, HTTP and FTP front doors. All three open onto the same per-attacker world."""
from __future__ import annotations

import asyncio
import hashlib
import posixpath
import re
import secrets
import time
import traceback
import urllib.parse
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import asyncssh

from .shaper import Shaper
from .shell import Shell, web_file
from .store import Store
from .world import World, norm, under

SSH_BANNER = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"
INJECTION = re.compile(r"\.\./|union\s+select|'\s*or\s|<script|\$\{jndi:|/etc/passwd|;\s*(?:cat|id|wget|curl)\b|\bcgi-bin/.*sh\b", re.I)


@dataclass
class Config:
    host: str = "127.0.0.1"
    ssh_port: int = 2222
    http_port: int = 8080
    ftp_port: int = 2121
    pasv_ports: tuple[int, int] = (30000, 30009)
    public_ip: str | None = None
    delay: float = 1.0
    per_ip: int = 10
    total: int = 200
    idle: int = 300


class Honeypot:
    def __init__(self, store: Store, config: Config):
        self.store, self.cfg = store, config
        self.open: Counter = Counter()
        self.servers: list = []

    # ---- shared ------------------------------------------------------------------

    def admit(self, ip: str) -> bool:
        if self.open[ip] >= self.cfg.per_ip or self.open.total() >= self.cfg.total:
            return False
        self.open[ip] += 1
        return True

    def release(self, ip: str) -> None:
        self.open[ip] -= 1
        if self.open[ip] <= 0:
            del self.open[ip]

    def emitter(self, world: World, ip: str, session: str, service: str):
        return lambda kind, techniques=(), **d: self.store.emit(world, ip, session, service, kind, techniques, **d)

    def login(self, ip, session, service, user, password) -> tuple[World, bool]:
        """Check a login. A planted secret always works and ties this address to its thief."""
        world = self.store.world_for(ip)
        stolen = self.store.token_owner(password)
        if stolen:
            owner, token = stolen
            if owner is not world:
                self.store.link(ip, owner)
                world = owner
            ok = user == token["user"] and world.user_exists(world.entry, user) or world.ledger.creds.get(f"{user}\0{password}", False)
            self.store.emit(world, ip, session, service, "honeytoken used", ("T1078",), token=token["kind"],
                            path=token["path"], where=f"{service} login")
        else:
            token, ok = None, self.store.login(world, user, password)
        self.store.emit(world, ip, session, service, "login", ("T1078",) if ok else ("T1110",),
                        user=user, password=password, ok=ok, honeytoken=bool(token))
        self.store.save(world)
        return world, ok

    async def start(self) -> None:
        c = self.cfg
        key_path = self.store.dir / "ssh_host_key"
        if not key_path.exists():
            asyncssh.generate_private_key("ssh-ed25519").write_private_key(str(key_path))
        self.servers = [
            await asyncssh.create_server(
                lambda: SSHFront(self), c.host, c.ssh_port, server_host_keys=[str(key_path)],
                server_version=SSH_BANNER, process_factory=self.ssh_session, login_timeout=60,
                agent_forwarding=False, x11_forwarding=False, keepalive_interval=60, line_editor=True,
                max_line_length=8192, allow_scp=False),
            await asyncio.start_server(self.http, c.host, c.http_port, limit=16384),
            await asyncio.start_server(self.ftp, c.host, c.ftp_port, limit=4096),
        ]

    def ports(self) -> tuple[int, int, int]:
        ssh, http, ftp = self.servers
        return ssh.get_port(), http.sockets[0].getsockname()[1], ftp.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        for s in self.servers:
            s.close()

    # ---- SSH -----------------------------------------------------------------------

    async def ssh_session(self, process: asyncssh.SSHServerProcess) -> None:
        conn = process.get_extra_info("connection")
        front: SSHFront = conn.get_owner()
        world, ip = front.world, front.ip
        session = secrets.token_hex(4)
        emit = self.emitter(world, ip, session, "ssh")
        user = process.get_extra_info("username")
        tty = process.get_terminal_type() is not None

        def write(text: str) -> None:
            if text:
                process.stdout.write(text)

        async def read(prompt: str, hidden=False) -> str | None:
            write(prompt)
            if hidden and tty:
                process.channel.set_echo(False)
            try:
                while True:
                    try:
                        line = await asyncio.wait_for(process.stdin.readline(), self.cfg.idle)
                        break
                    except asyncssh.TerminalSizeChanged:
                        continue
                    except asyncssh.BreakReceived:
                        write("^C\n")
                        return ""
                    except asyncssh.SignalReceived:
                        return None
            finally:
                if hidden and tty:
                    process.channel.set_echo(True)
                    write("\n")
            return line.rstrip("\r\n") if line else None

        async def ask(prompt: str) -> str | None:
            return await read(prompt, hidden=True) if tty else None

        shell = Shell(world, emit, user, ask, write, self.cfg.delay)

        async def run(line: str) -> None:
            try:
                await shell.run_line(line)
            except (asyncio.TimeoutError, ConnectionError, asyncssh.Error):
                raise
            except Exception:  # a bug here must not drop the session and give the game away
                traceback.print_exc()
                emit("internal error", (), line=line)
                write("Segmentation fault (core dumped)\n")

        emit("session opened", (), client=str(conn.get_extra_info("client_version")), interactive=tty)
        try:
            if process.command is not None:
                await run(process.command)
            else:
                if tty:
                    write("Welcome to Ubuntu 22.04.5 LTS (GNU/Linux 5.15.0-139-generic x86_64)\n\n")
                while not shell.closed:
                    line = await read(shell.prompt() if tty else "")
                    if line is None:
                        break
                    await run(line)
                    self.store.save(world)
            process.exit(shell.status)
        except (asyncio.TimeoutError, BrokenPipeError, ConnectionError, asyncssh.Error):
            process.exit(1)
        finally:
            self.store.save(world)
            emit("session closed")

    # ---- HTTP ------------------------------------------------------------------------

    async def http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip = writer.get_extra_info("peername")[0]
        if not self.admit(ip):
            return writer.close()
        try:
            async with asyncio.timeout(20):
                await self.http_request(ip, reader, writer)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, ConnectionError, ValueError):
            pass
        finally:
            self.release(ip)
            writer.close()

    async def http_request(self, ip, reader, writer) -> None:
        raw = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1")
        first, *rows = raw.split("\r\n")
        method, target, _ = first.split(" ", 2)
        headers = {k.strip().lower(): v.strip() for k, _, v in (r.partition(":") for r in rows) if k}
        size = min(int(headers.get("content-length", 0) or 0), 65536)
        body = (await reader.readexactly(size)).decode("utf-8", "replace") if size > 0 else ""
        session = secrets.token_hex(4)
        world = self.store.world_for(ip)
        path = urllib.parse.unquote(target)
        techniques = []
        if INJECTION.search(path + "\n" + body + "\n" + headers.get("user-agent", "")):
            techniques.append("T1190")
        if method == "POST" and path.split("?")[0].rstrip("/") == "/admin":
            form = urllib.parse.parse_qs(body)
            user, password = (form.get(k, [""])[0] for k in ("username", "password"))
            world, ok = self.login(ip, session, "http", user, password)
            status = 503 if ok else 401
            page = "<h1>Down for maintenance</h1><p>Your account is fine. Try again after 06:00 UTC.</p>\n" if ok \
                else "<h1>Sign in failed</h1><p>Check your username and password.</p>\n"
        elif method not in ("GET", "HEAD", "POST"):
            status, page = 405, "<h1>405 Not Allowed</h1>\n"
        else:
            shaper = Shaper(world, lambda kind, **d: self.store.emit(world, ip, session, "http", kind, (), **d))
            status, page = web_file(world, shaper, path)
        if status in (403, 404):
            techniques.append("T1595.003")
        elif status == 200 and any(t["path"] == norm("/var/www/html/" + path.split("?")[0]) for t in world.tokens):
            techniques.append("T1552.001")
        self.store.emit(world, ip, session, "http", "request", techniques, method=method, path=path, status=status,
                        agent=headers.get("user-agent", ""), body=body)
        self.store.save(world)
        reason = {200: "OK", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
                  405: "Not Allowed", 503: "Service Temporarily Unavailable"}[status]
        data = page.encode()
        ctype = "text/html" if page.lstrip().startswith("<") and not page.startswith("<?") or path.endswith("/") else "text/plain"
        writer.write((f"HTTP/1.1 {status} {reason}\r\nServer: nginx/1.18.0 (Ubuntu)\r\n"
                      f"Date: {time.strftime('%a, %d %b %Y %H:%M:%S GMT', time.gmtime())}\r\n"
                      f"Content-Type: {ctype}\r\nContent-Length: {len(data)}\r\nConnection: close\r\n\r\n").encode())
        writer.write(b"" if method == "HEAD" else data)
        await writer.drain()

    # ---- FTP -------------------------------------------------------------------------

    async def ftp(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip = writer.get_extra_info("peername")[0]
        if not self.admit(ip):
            return writer.close()
        session = FTPSession(self, ip, reader, writer)
        try:
            await session.run()
        except (asyncio.TimeoutError, ConnectionError, ValueError, asyncio.LimitOverrunError):
            pass
        finally:
            session.close_data()
            self.release(ip)
            writer.close()


class SSHFront(asyncssh.SSHServer):
    def __init__(self, pot: Honeypot):
        self.pot, self.world, self.ip, self.admitted = pot, None, "", False
        self.session = secrets.token_hex(4)

    def connection_made(self, conn) -> None:
        self.ip = conn.get_extra_info("peername")[0]
        self.admitted = self.pot.admit(self.ip)
        if not self.admitted:
            conn.abort()

    def connection_lost(self, exc) -> None:
        if self.admitted:
            self.pot.release(self.ip)

    def begin_auth(self, username) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.world, ok = self.pot.login(self.ip, self.session, "ssh", username, password)
        return ok

    def validate_public_key(self, username: str, key) -> bool:
        # Called for keys merely offered too, so "used" is logged once auth completes.
        found = self.pot.store.token_owner(key.get_fingerprint())
        self.stolen = found if found and found[1]["user"] == username else None
        return bool(self.stolen) and self.stolen[0].user_exists(self.stolen[0].entry, username)

    def auth_completed(self) -> None:
        stolen = getattr(self, "stolen", None)
        if self.world is None and stolen:
            self.world, token = stolen
            self.pot.store.link(self.ip, self.world)
            self.pot.store.emit(self.world, self.ip, self.session, "ssh", "honeytoken used", ("T1078",),
                                token=token["kind"], path=token["path"], where="ssh login")

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        world = self.world or self.pot.store.world_for(self.ip)
        self.pot.store.emit(world, self.ip, self.session, "ssh", "tunnel refused", ("T1090",),
                            to=f"{dest_host}:{dest_port}")
        return False


class FTPSession:
    ROOT = "/srv/ftp"

    def __init__(self, pot, ip, reader, writer):
        self.pot, self.ip, self.reader, self.writer = pot, ip, reader, writer
        self.world = pot.store.world_for(ip)
        self.session = secrets.token_hex(4)
        self.user, self.ok, self.cwd = "", False, "/"
        self.data_server = None
        self.data: asyncio.Future | None = None

    def emit(self, kind, techniques=(), **d):
        self.pot.store.emit(self.world, self.ip, self.session, "ftp", kind, techniques, **d)

    def say(self, text: str) -> None:
        self.writer.write((text + "\r\n").encode())

    def real(self, name: str) -> str:
        return norm(self.ROOT + norm(posixpath.join(self.cwd, name)))

    def close_data(self) -> None:
        if self.data_server:
            self.data_server.close()
            self.data_server = None
        if self.data and self.data.done() and not self.data.cancelled():
            self.data.result()[1].close()
        self.data = None

    async def open_data(self) -> int | None:
        self.close_data()
        self.data = future = asyncio.get_running_loop().create_future()

        def arrived(r, w):
            if w.get_extra_info("peername")[0] != self.ip or future.done():
                return w.close()
            future.set_result((r, w))

        lo, hi = self.pot.cfg.pasv_ports
        for port in range(lo, hi + 1):
            try:
                self.data_server = await asyncio.start_server(arrived, self.pot.cfg.host, port)
                return self.data_server.sockets[0].getsockname()[1]
            except OSError:
                continue
        return None

    async def transfer(self, send: bytes | None) -> bytes | None:
        """Send bytes, or receive up to 5 MB when send is None."""
        if self.data is None:
            self.say("425 Use PORT or PASV first.")
            return None
        self.say("150 Here comes the data.")
        r, w = await asyncio.wait_for(self.data, 15)
        got = b""
        if send is not None:
            w.write(send)
            await w.drain()
        else:
            while len(got) < 5_000_000 and (chunk := await asyncio.wait_for(r.read(65536), 30)):
                got += chunk
        self.close_data()
        self.say("226 Transfer complete.")
        return got

    async def run(self) -> None:
        self.say("220 (vsFTPd 3.0.5)")
        while True:
            await self.writer.drain()
            raw = await asyncio.wait_for(self.reader.readline(), 120)
            if not raw:
                return
            verb, _, arg = raw.decode("utf-8", "replace").strip().partition(" ")
            verb = verb.upper()
            if verb == "QUIT":
                self.say("221 Goodbye.")
                return await self.writer.drain()
            if verb not in ("USER", "PASS", "FEAT", "SYST", "OPTS", "AUTH") and not self.ok:
                self.say("530 Please login with USER and PASS.")
                continue
            handler = getattr(self, "on_" + verb.lower(), None) if verb.isalpha() else None
            if handler is None:
                self.say("500 Unknown command.")
                continue
            result = handler(arg)
            if asyncio.iscoroutine(result):
                await result
            self.pot.store.save(self.world)

    def on_user(self, a):
        self.user, self.ok = a, False
        self.say("331 Please specify the password.")

    async def on_pass(self, a):
        if self.user.lower() in ("anonymous", "ftp"):
            self.ok = True
            self.emit("login", ("T1078",), user=self.user, password=a, ok=True, honeytoken=False)
        else:
            self.world, self.ok = self.pot.login(self.ip, self.session, "ftp", self.user, a)
        if not self.ok:
            await asyncio.sleep(1 * self.pot.cfg.delay)
        self.say("230 Login successful." if self.ok else "530 Login incorrect.")

    def on_syst(self, a):
        self.say("215 UNIX Type: L8")

    def on_feat(self, a):
        self.say("211-Features:\r\n EPSV\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End")

    def on_opts(self, a):
        self.say("200 Always in UTF8 mode.")

    def on_type(self, a):
        self.say("200 Switching mode.")

    def on_noop(self, a):
        self.say("200 NOOP ok.")

    def on_pwd(self, a):
        self.say(f'257 "{self.cwd}" is the current directory')

    def on_cwd(self, a):
        node = self.world.observe_path(self.world.entry, self.real(a))
        if node and node.kind == "dir":
            self.cwd = norm(posixpath.join(self.cwd, a))
            self.say("250 Directory successfully changed.")
        else:
            self.say("550 Failed to change directory.")

    def on_cdup(self, a):
        self.on_cwd("..")

    def on_port(self, a):  # connecting back out would let the honeypot be used against others
        self.emit("bounce refused", ("T1090",), to=a)
        self.say("500 Illegal PORT command.")

    on_eprt = on_port

    async def on_pasv(self, a):
        port = await self.open_data()
        if port is None:
            return self.say("425 Cannot open a data connection.")
        ip = self.pot.cfg.public_ip or self.writer.get_extra_info("sockname")[0]
        self.say(f"227 Entering Passive Mode ({ip.replace('.', ',')},{port >> 8},{port & 255}).")

    async def on_epsv(self, a):
        port = await self.open_data()
        self.say(f"229 Entering Extended Passive Mode (|||{port}|)" if port else "425 Cannot open a data connection.")

    def _rows(self, a, long):
        host, path = self.world.entry, self.real(a if a and not a.startswith("-") else "")
        node = self.world.observe_path(host, path)
        if node is None or node.kind != "dir":
            return ""
        rows = ""
        for name in self.world.observe_list(host, path, False):
            n = self.world.observe_path(host, norm(f"{path}/{name}"))
            size = 4096 if n.kind == "dir" else len(n.content.encode())
            when = time.strftime("%b %d %H:%M", time.gmtime(n.mtime))
            rows += (f"{'drwxr-xr-x' if n.kind == 'dir' else '-rw-r--r--'}    1 0        0        {size:>8} {when} " if long else "") + name + "\r\n"
        return rows

    async def on_list(self, a):
        self.emit("listed", ("T1083",), path=self.cwd)
        await self.transfer(self._rows(a, True).encode())

    async def on_nlst(self, a):
        await self.transfer(self._rows(a, False).encode())

    def _file(self, a):
        host, path = self.world.entry, self.real(a)
        Shaper(self.world, lambda kind, **d: self.emit(kind, (), **d)).on_file_request(host, path)
        node = self.world.observe_path(host, path)
        return node if node and node.kind == "file" and under(path, self.ROOT) else None

    def on_size(self, a):
        node = self._file(a)
        self.say(f"213 {len(node.content.encode())}" if node else "550 Could not get file size.")

    async def on_retr(self, a):
        node = self._file(a)
        self.emit("downloaded" if node else "missing file", ("T1005",) if node else (), path=self.real(a))
        if node is None:
            return self.say("550 Failed to open file.")
        await self.transfer(node.content.encode())

    async def on_stor(self, a):
        data = await self.transfer(None)
        if data is None:
            return
        self.emit("uploaded", ("T1105",), path=self.real(a), size=len(data), sha256=hashlib.sha256(data).hexdigest())
        host, path = self.world.entry, self.real(a)
        node = host.files.get(path)
        parent = host.files.get(posixpath.dirname(path))
        if parent and parent.kind == "dir" and (node is None or node.kind == "file") \
                and sum(n.origin == "attacker" for n in host.files.values()) < 200:
            self.world.put(host, path, data[:64000].decode("utf-8", "replace"), "ftp", 0o644, "attacker", time.time())
