"""Turns recorded events into a timeline and an ATT&CK Navigator layer."""
from __future__ import annotations

import json
import re
import time
from collections import Counter
from pathlib import Path

from .attack import ATTACK_VERSION, TECHNIQUES
from .store import Store


def _code(value, limit=160) -> str:
    """Attacker text made safe for a Markdown table and for a terminal."""
    text = str(value).encode("unicode_escape").decode()
    text = re.sub(r"\\\\", r"\\", text)
    text = text[:limit] + ("..." if len(text) > limit else "")
    return "`" + text.replace("`", "'").replace("|", "\\|") + "`"


def describe(e: dict) -> str:
    d, k = e["data"], e["kind"]
    if k == "command":
        return f"Ran {_code(d['line'])} on {d['host']}"
    if k == "login":
        how = "with a planted secret" if d.get("honeytoken") else "accepted" if d["ok"] else "rejected"
        return f"Login as {_code(d['user'])} {how}"
    if k == "honeytoken used":
        return f"**Used the planted {d['token']} secret** from {_code(d['path'])}, on {d['where']}"
    if k == "morph":
        return f"_Network changed: {d['action']}_, {_code(d['target'])}, because of {_code(d['because'])}"
    if k == "isolated":
        return f"**Isolated** because of {_code(d['because'])}"
    if k == "request":
        return f"{_code(d['method'] + ' ' + d['path'])} returned {d['status']}"
    return k if not d else f"{k}: " + ", ".join(f"{a} {_code(b)}" for a, b in d.items())


def layer(attacker: str, events: list[dict]) -> dict:
    counts = Counter(t for e in events for t in e["techniques"])
    notes: dict[str, str] = {}
    for e in events:
        for t in e["techniques"]:
            notes.setdefault(t, "First seen: " + describe(e).replace("`", "").replace("**", ""))
    return {
        "name": f"honeyshift {attacker}",
        "versions": {"attack": ATTACK_VERSION, "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Techniques recorded for attacker {attacker}",
        "techniques": [{"techniqueID": t, "score": n, "comment": notes[t], "enabled": True,
                        "showSubtechniques": "." in t} for t, n in sorted(counts.items())],
        "gradient": {"colors": ["#fde2c5", "#c2410c"], "minValue": 1, "maxValue": max(counts.values(), default=1)},
    }


def markdown(store: Store, attacker: str, events: list[dict]) -> str:
    world = store.get(attacker)
    counts = Counter(t for e in events for t in e["techniques"])
    ips = sorted({e["ip"] for e in events})
    stamp = lambda ts: time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts))
    out = [f"# Attacker {attacker}", "",
           f"- Addresses: {', '.join(ips)}",
           f"- Active: {stamp(events[0]['ts'])} to {stamp(events[-1]['ts'])} UTC",
           f"- Commands run: {sum(e['kind'] == 'command' for e in events)}",
           f"- Changes to the network: {sum(e['kind'] == 'morph' for e in events)}",
           f"- Isolated: {'yes, ' + world.isolated_why if world.isolated else 'no'}",
           "", "## Techniques", "", "| Technique | Name | Tactic | Times |", "|---|---|---|---|"]
    out += [f"| {t} | {TECHNIQUES[t][0]} | {TECHNIQUES[t][1]} | {n} |" for t, n in counts.most_common()]
    out += ["", "## Timeline (UTC)", "", "| Time | Service | What happened | ATT&CK |", "|---|---|---|---|"]
    out += [f"| {stamp(e['ts'])[11:]} | {e['service']} | {describe(e)} | {' '.join(e['techniques'])} |" for e in events]
    out += ["", "## Planted secrets", ""]
    used = {e["data"].get("path") for e in events if e["kind"] == "honeytoken used"}
    out += [f"- {t['kind']} at {_code(t['path'])}: {'used' if t['path'] in used else 'not used'}"
            for t in world.tokens] or ["None."]
    return "\n".join(out) + "\n"


def write(store: Store, attacker: str, out: Path) -> list[Path]:
    events = store.events(attacker)
    if not events:
        raise SystemExit(f"No events recorded for {attacker}")
    out.mkdir(parents=True, exist_ok=True)
    md, js = out / f"{attacker}.md", out / f"{attacker}-navigator.json"
    md.write_text(markdown(store, attacker, events), "utf-8")
    js.write_text(json.dumps(layer(attacker, events), indent=2), "utf-8")
    return [md, js]
