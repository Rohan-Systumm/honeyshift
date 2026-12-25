"""Decides how the network changes in response to what the attacker does."""
from __future__ import annotations

import ipaddress
import posixpath
import string

import asyncssh

from .world import NOT_TOP_1000, PORT_ROLE, Host, World

# What the attacker asks for -> the kind of secret that gets planted
BY_NAME = {
    ".env": "env", "credentials": "aws", "id_rsa": "ssh_key", "id_ed25519": "ssh_key",
    "id_ecdsa": "ssh_key", "wp-config.php": "wordpress", "database.yml": "dbyml", ".my.cnf": "mycnf",
    ".pgpass": "pgpass", ".netrc": "netrc", ".git-credentials": "gitcred", ".htpasswd": "htpasswd",
    "backup.sql": "sqldump", "config": "kube",
}
# Tried in order, to find a name that fits a wildcard such as "*.pem"
SAMPLES = [".env", "id_rsa", "id_ed25519", "wp-config.php", "database.yml", ".my.cnf", ".pgpass", ".netrc",
           ".git-credentials", ".htpasswd", "backup.sql", "credentials", "deploy.pem", "server.key",
           "db.conf", "secrets.json", "credentials.json", "secrets.yml", "passwords.txt", "config.php.bak"]
KEYWORDS = ["password", "passwd", "DB_PASSWORD", "secret", "SECRET_KEY", "token", "api_key", "apikey",
            "API_KEY", "aws_secret_access_key", "AKIA", "credential", "PRIVATE KEY", "pwd", "pass"]


class Shaper:
    def __init__(self, world: World, emit):
        self.w = world
        self.emit = emit

    # ---- scanning ----------------------------------------------------------

    def on_scan(self, network, ports: list[int] | None) -> None:
        """Before a scan is answered, make sure it has something to find."""
        w = self.w
        ours = ipaddress.ip_network(f"{w.net}.0/24")
        if w.isolated or not network.overlaps(ours):
            return
        if ports is None:
            if not w.generic_scan_done:
                w.generic_scan_done = True
                self._reveal("mysql", network, "a general scan")
            return
        wanted = [p for p in ports if p in PORT_ROLE and p != 22]
        if len(wanted) > 6:  # a broad port list is not a hint about what they want
            return self.on_scan(network, None)
        for port in wanted:
            in_range = [h for h in w.hosts.values() if ipaddress.ip_address(h.ip) in network]
            if any(port in h.ports for h in in_range):
                continue
            if network.num_addresses < 8:  # one address at a time: only some should pay off
                ip = str(network.network_address)
                if w.rng("probe", ip, port).random() > 0.1 and ip not in w.hosts:
                    continue
            self._reveal(PORT_ROLE[port], network, f"a scan for port {port}", port)

    def _reveal(self, role, network, why, port=None) -> None:
        w = self.w
        host = w.add_host(role, within=network)
        if host:
            self.emit("morph", action="host appeared", target=f"{host.name} ({host.ip})",
                      role=role, because=why)
            return
        for h in w.hosts.values():  # every address is taken or checked, so use a port nobody looked at
            if port and h is not w.entry and ipaddress.ip_address(h.ip) in network and w.open_port(h, port):
                self.emit("morph", action="port opened", target=f"{h.name} ({h.ip}):{port}", because=why)
                return

    def default_ports(self) -> list[int]:
        return [p for p in PORT_ROLE if p not in NOT_TOP_1000] + [53, 135]

    # ---- credential hunting ---------------------------------------------------

    def on_file_request(self, host: Host, path: str) -> None:
        """Someone asked for one exact path."""
        kind = self.kind_of(path)
        if kind and path not in host.files:
            self._plant(host, [path], kind, None, f"a request for {path}")

    def on_name_search(self, host: Host, root: str, matches, shown: str, home: str) -> None:
        """Someone ran find with a name pattern."""
        if self._already(host, root, lambda t: matches(posixpath.basename(t["path"]))):
            return
        for name in SAMPLES:
            if matches(name):
                kind = self.kind_of("/.aws/credentials" if name == "credentials" else name)
                sub = {"ssh_key": ".ssh/", "aws": ".aws/"}.get(kind, "")
                if self._plant(host, self._places(host, root, sub + name, home), kind, None,
                               f"a search for files named {shown}"):
                    return

    def on_text_search(self, host: Host, root: str, matches, pattern: str, home: str) -> None:
        """Someone ran grep. Plant a line that their own pattern will hit."""
        lowered = pattern.lower()
        if not any(k.lower() in lowered for k in KEYWORDS + ["cred", "key"]):
            return
        if self._already(host, root, lambda t: any(
                matches(x) for x in (host.files[t["path"]].content or "").splitlines())):
            return
        literal = [pattern] if pattern.replace("_", "").replace("-", "").isalnum() else []
        word = next((k for k in literal + KEYWORDS if matches(f"{k}=")), None)
        if word is None:
            return
        kind = "aws" if word.lower().startswith(("aws", "akia")) else "ssh_key" if "PRIVATE" in word else "conf"
        names = {"aws": [".aws/credentials"], "ssh_key": [".ssh/id_rsa"],
                 "conf": ["db.conf", "app.conf", "settings.local", ".secrets"]}[kind]
        places = [p for n in names for p in self._places(host, root, n, home)]
        self._plant(host, places, kind, word, f"a search for text matching {pattern}", matches)

    def _already(self, host, root, test) -> bool:
        return any(t["host"] == host.ip and t["path"] in host.files
                   and (root == "/" or t["path"].startswith(root.rstrip("/") + "/")) and test(t)
                   for t in self.w.tokens)

    @staticmethod
    def kind_of(path: str) -> str | None:
        base = posixpath.basename(path)
        if base == "credentials":
            return "aws" if ".aws" in path else None
        if base == "config":
            return "kube" if ".kube" in path else None
        if base in BY_NAME:
            return BY_NAME[base]
        if base.startswith(".env"):
            return "env"
        if base.startswith("wp-config") or base == "config.php.bak":
            return "wordpress"
        if base.endswith((".pem", ".key")):
            return "ssh_key"
        if base.endswith(".sql"):
            return "sqldump"
        if base in SAMPLES:
            return "json" if base.endswith(".json") else "conf"
        return None

    @staticmethod
    def _places(host: Host, root: str, name: str, home: str) -> list[str]:
        folders = [home, "/opt/app/config", "/opt/app", "/var/www/html", "/var/backups", "/srv/share/it",
                   "/etc/app", "/var/lib/app", "/usr/local/etc"]
        if name.startswith((".ssh/", ".aws/")):
            folders = [home, "/var/backups/home", "/opt/backup"]
        root = root.rstrip("/") or "/"
        inside = [f for f in folders if root == "/" or f == root or f.startswith(root + "/")]
        if root != "/" and root in host.files:
            inside += [root, root + "/old"]
        return [f"{f}/{name}" for f in inside]

    def _plant(self, host, paths, kind, word, why, matches=None) -> bool:
        w = self.w
        if w.isolated or len(w.tokens) >= 25:
            return False
        rng = w.rng("token", len(w.tokens))
        secret = "".join(rng.choices(string.ascii_letters + string.digits, k=18))
        target = next((h for h in w.hosts.values() if h.role == "mysql"), None) or w.add_host("mysql") \
            or next(h for h in w.hosts.values() if h.role == "files")
        user = target.users[0]
        extra = {}
        if kind == "ssh_key":
            key = asyncssh.generate_private_key("ssh-ed25519", comment=f"{user}@{target.name}")
            text = key.export_private_key().decode()
            secret = key.get_fingerprint()
        elif kind == "aws":
            access = "AKIA" + "".join(rng.choices(string.ascii_uppercase + "234567", k=16))
            secret = "".join(rng.choices(string.ascii_letters + string.digits + "/+", k=40))
            extra = {"access_key": access}
            text = f"[default]\naws_access_key_id = {access}\naws_secret_access_key = {secret}\nregion = us-east-1\n"
        else:
            text = self._text(kind, word, user, secret, target)
        if matches and not any(matches(line) for line in text.splitlines()):
            return False
        owner = "www-data" if host is w.entry and paths and "/var/www" in paths[0] else host.users[0]
        for path in paths:
            if w.can_add(host, path, text):
                mode = 0o600 if kind in ("ssh_key", "aws") else 0o644
                w.put(host, path, text, owner, mode, "planted")
                w.tokens.append({"secret": secret, "kind": kind, "path": path, "host": host.ip,
                                 "user": user, "target": target.ip, **extra})
                self.emit("morph", action="honeytoken planted", target=f"{host.name}:{path}",
                          token=kind, points_to=f"{user}@{target.name} ({target.ip})", because=why)
                return True
        return False

    def _text(self, kind, word, user, secret, t: Host) -> str:
        db = f"{self.w.company}_prod"
        return {
            "env": f"APP_ENV=production\nDB_HOST={t.ip}\nDB_NAME={db}\nDB_USER={user}\nDB_PASSWORD={secret}\n",
            "wordpress": f"<?php\ndefine('DB_NAME', '{db}');\ndefine('DB_USER', '{user}');\n"
                         f"define('DB_PASSWORD', '{secret}');\ndefine('DB_HOST', '{t.ip}');\n",
            "dbyml": f"production:\n  adapter: mysql2\n  host: {t.ip}\n  database: {db}\n  username: {user}\n  password: {secret}\n",
            "mycnf": f"[client]\nhost={t.ip}\nuser={user}\npassword={secret}\n",
            "pgpass": f"{t.ip}:5432:{db}:{user}:{secret}\n",
            "netrc": f"machine {t.ip}\nlogin {user}\npassword {secret}\n",
            "gitcred": f"http://{user}:{secret}@{t.ip}\n",
            "htpasswd": f"# {user}:{secret} until the hash is regenerated\n",
            "sqldump": f"-- MySQL dump 10.13  Host: {t.ip}  Database: {db}\n-- mysqldump -h {t.ip} -u {user} -p{secret} {db}\n"
                       "CREATE TABLE customers (id int, email varchar(255));\n",
            "kube": f"apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    server: https://{t.ip}:6443\n  name: prod\n"
                    f"users:\n- name: {user}\n  user:\n    password: {secret}\n",
            "json": f'{{\n  "host": "{t.ip}",\n  "username": "{user}",\n  "password": "{secret}"\n}}\n',
        }.get(kind) or f"# {t.name} {t.ip}\nuser={user}\n{word or 'password'}={secret}\n"

    # ---- isolation --------------------------------------------------------------

    def isolate(self, why: str) -> None:
        """Freeze the network. What was visible stays visible; no path leads on."""
        if not self.w.isolated:
            self.w.isolated, self.w.isolated_why = True, why
            self.emit("isolated", because=why)
