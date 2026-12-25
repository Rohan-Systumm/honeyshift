"""Keeps worlds, events and the links between addresses, stolen secrets and attackers."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import sys
import time
from pathlib import Path

from .world import World


def _short(value):
    return value[:2000] if isinstance(value, str) else value


class Store:
    def __init__(self, folder: Path | str, max_attackers=20000, max_log_mb=500, accept_after=3):
        self.dir = Path(folder)
        (self.dir / "worlds").mkdir(parents=True, exist_ok=True)
        self.log = self.dir / "events.jsonl"
        self.index_path = self.dir / "index.json"
        self.max_attackers, self.max_log = max_attackers, max_log_mb * 1_000_000
        self.accept_after = accept_after
        self.live: dict[str, World] = {}
        self.index = {"ips": {}, "secrets": {}}
        if self.index_path.exists():
            self.index = json.loads(self.index_path.read_text("utf-8"))

    @staticmethod
    def _write(path: Path, text: str) -> None:
        tmp = path.with_suffix(".tmp")
        tmp.write_text(text, "utf-8")
        for wait in (0.02, 0.1, 0.3, None):  # Windows can briefly lock a file being scanned
            try:
                return os.replace(tmp, path)
            except PermissionError:
                if wait is None:
                    raise
                time.sleep(wait)

    def world_for(self, ip: str) -> World:
        addr = ipaddress.ip_address(ip.split("%")[0])
        if addr.version == 6:
            mapped = addr.ipv4_mapped
            ip = str(mapped or ipaddress.ip_network(f"{addr}/64", strict=False).network_address)
        attacker = self.index["ips"].get(ip)
        if attacker is None:
            full = len(self.index["ips"]) >= self.max_attackers
            attacker = "overflow" if full else "a" + hashlib.sha256(ip.encode()).hexdigest()[:10]
            if not full:
                self.index["ips"][ip] = attacker
                self._write(self.index_path, json.dumps(self.index))
        return self.get(attacker)

    def get(self, attacker: str) -> World:
        if attacker not in self.live:
            path = self.dir / "worlds" / f"{attacker}.json"
            self.live[attacker] = World.load(path.read_text("utf-8")) if path.exists() else World(attacker)
        return self.live[attacker]

    def save(self, world: World) -> None:
        self._write(self.dir / "worlds" / f"{world.attacker}.json", world.dump())
        fresh = {s: world.attacker for t in world.tokens for s in (t["secret"], t.get("access_key"))
                 if s and s not in self.index["secrets"]}
        if fresh:
            self.index["secrets"].update(fresh)
            self._write(self.index_path, json.dumps(self.index))

    def emit(self, world: World, ip: str, session: str, service: str, kind: str, techniques=(), **data) -> None:
        if self.log.exists() and self.log.stat().st_size > self.max_log:
            print("honeyshift: event log is full, not recording", file=sys.stderr)
            return
        event = {"ts": time.time(), "attacker": world.attacker, "ip": ip, "session": session,
                 "service": service, "kind": kind, "techniques": list(techniques),
                 "data": {k: _short(v) for k, v in data.items()}}
        with self.log.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

    def events(self, attacker: str | None = None) -> list[dict]:
        if not self.log.exists():
            return []
        with self.log.open(encoding="utf-8") as f:
            rows = [json.loads(line) for line in f if line.strip()]
        return [e for e in rows if attacker in (None, e["attacker"])]

    # ---- logins ----------------------------------------------------------------

    def token_owner(self, secret: str) -> tuple[World, dict] | None:
        attacker = self.index["secrets"].get(secret)
        if attacker is None:
            return None
        world = self.get(attacker)
        token = next((t for t in world.tokens if secret in (t["secret"], t.get("access_key"))), None)
        return (world, token) if token else None

    def link(self, ip: str, world: World) -> None:
        """A stolen secret came back from a new address: same attacker, same world."""
        self.index["ips"][ip] = world.attacker
        self._write(self.index_path, json.dumps(self.index))

    def login(self, world: World, user: str, password: str) -> bool:
        """Let a guess in after a few failures, and give the same answer every time after."""
        key = f"{user}\0{password}"
        led = world.ledger
        if key in led.creds:
            return led.creds[key]
        led.attempts += 1
        ok = (led.attempts >= self.accept_after and bool(password)
              and re.fullmatch(r"[a-z_][a-z0-9_.-]{0,31}", user) is not None
              and world.user_exists(world.entry, user))
        if len(led.creds) < 5000:
            led.creds[key] = ok
        return ok
