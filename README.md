# honeyshift

A shape-shifting honeypot. It pretends to be a small company network over SSH, HTTP and FTP.
While an attacker is inside, the network rearranges itself based on what they do, and
everything they try is recorded as a timeline mapped to MITRE ATT&CK.

## How it changes shape

| The attacker | The network |
|---|---|
| Scans for a port, such as Redis | A matching host appears, or an unchecked port on a known host opens |
| Hunts for credentials | A secret unique to them is planted in the form they searched for: `.env`, AWS keys, an SSH key, or a line matching their `grep` |
| Uses a planted secret | It works. It opens the next decoy machine, and links them if they return from a new address |
| Sends data out, opens a reverse shell or starts a miner | The session is quietly isolated. Everything still looks alive, but nothing leads anywhere |

Each attacker gets a private copy of the network. **Nothing they have already seen is ever
contradicted:** every answer is written to a ledger, and a change is only allowed where that
attacker has not looked. If they listed a folder, no file will appear in it later. If a scan
showed an address as down, it stays down.

## Try it

Needs Python 3.11 or newer.

```
pip install -e ".[dev]"
honeyshift demo
```

The demo starts a private honeypot, breaks into it over real connections, and writes a report
to `report/`. To run it yourself and poke around:

```
honeyshift serve
ssh -p 2222 root@localhost        # the third password you try gets in
curl http://localhost:8080/.env
```

Then see what was recorded:

```
honeyshift attackers
honeyshift report
```

Each report is a Markdown timeline plus a JSON layer you can open in the
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/). Techniques use ATT&CK v20.

With Docker: `docker compose up --build`. On Windows and Mac, Docker Desktop hides visitors'
addresses, so everyone shares one world. Use a Linux host to keep attackers apart.

## Safety

- The shell is simulated. Attacker commands never run a program, open a connection, look up a
  name or touch a real file. Downloads are faked, and only the address is recorded.
- SSH tunnels, SFTP and FTP bounce connections are refused and logged.
- Input size, output size, regular expressions, loops, stored files and connections are limited.
- It listens on this computer only unless you pass `--host`.

### Putting it online

A honeypot invites attacks, so give it a throwaway server that holds nothing else and cannot
reach anything you care about. Never use your home or campus network. Run it in the container,
block outgoing connections at the cloud firewall, and check that your provider allows honeypots.
`data/` will hold IP addresses and passwords that people typed, so keep it private.

## Limits

- It is a simulation, so a careful human can spot it. Python scripts, unusual commands and
  downloaded programs do not really run.
- Windows, database and web decoys show up in scans, but only the Linux decoys can be logged in to.
- Techniques are recognised by pattern, so a well-disguised command can be missed.

## Tests

```
pytest
```

The main one runs random sequences of scans, searches and file reads against 40 generated
networks, with restarts in between, and fails if any repeated question gets a different answer.
