from __future__ import annotations

import argparse
import asyncio
import sys
import tempfile
from collections import Counter
from pathlib import Path

from . import __version__, report
from .services import Config, Honeypot
from .store import Store


def _range(text: str) -> tuple[int, int]:
    lo, _, hi = text.partition("-")
    return int(lo), int(hi or lo)


async def _serve(args) -> None:
    store = Store(args.data, accept_after=args.accept_after)
    pot = Honeypot(store, Config(args.host, args.ssh_port, args.http_port, args.ftp_port,
                                 args.pasv_ports, args.public_ip))
    await pot.start()
    ssh, http, ftp = pot.ports()
    print(f"honeyshift is listening on {args.host}: SSH {ssh}, HTTP {http}, FTP {ftp}. Data goes to {store.dir}", flush=True)
    await asyncio.Event().wait()


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="honeyshift", description="A honeypot that rearranges itself around each attacker.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the honeypot")
    s.add_argument("--host", default="127.0.0.1", help="address to listen on (default: this computer only)")
    s.add_argument("--ssh-port", type=int, default=2222)
    s.add_argument("--http-port", type=int, default=8080)
    s.add_argument("--ftp-port", type=int, default=2121)
    s.add_argument("--pasv-ports", type=_range, default=(30000, 30009), help="FTP data ports, such as 30000-30009")
    s.add_argument("--public-ip", help="address FTP gives to clients, when behind NAT or Docker")
    s.add_argument("--accept-after", type=int, default=3, help="let the Nth password guess in (default: 3)")
    ls = sub.add_parser("attackers", help="list recorded attackers")
    r = sub.add_parser("report", help="write a timeline and an ATT&CK Navigator layer")
    r.add_argument("attacker", nargs="?", help="attacker id (default: all of them)")
    r.add_argument("--out", default="report")
    for x in (s, ls, r):
        x.add_argument("--data", default="data")
    d = sub.add_parser("demo", help="attack a private copy of the honeypot and write the report")
    d.add_argument("--out", default="report")
    args = p.parse_args(argv)

    if args.cmd == "serve":
        try:
            asyncio.run(_serve(args))
        except KeyboardInterrupt:
            pass
        return 0
    if args.cmd == "demo":
        from .demo import run
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            files = asyncio.run(run(Path(tmp), Path(args.out)))
        print("\nReport:", *files, sep="\n  ")
        return 0
    store = Store(args.data)
    counts = Counter(e["attacker"] for e in store.events())
    if args.cmd == "attackers":
        for a, n in counts.most_common():
            w = store.get(a)
            ips = [ip for ip, owner in store.index["ips"].items() if owner == a]
            print(f"{a}  {n:>5} events  {'isolated' if w.isolated else 'active':<8}  {', '.join(ips[:5])}")
        if not counts:
            print("No attackers recorded yet.")
        return 0
    if args.attacker and args.attacker not in counts:
        print(f"No events recorded for {args.attacker}", file=sys.stderr)
        return 1
    for a in [args.attacker] if args.attacker else counts:
        print(*report.write(store, a, Path(args.out)), sep="\n")
    return 0
