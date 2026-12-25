"""Real SSH, HTTP and FTP clients against a running honeypot."""
import asyncio
import ftplib
import io
import json
import urllib.error
import urllib.parse
import urllib.request

import asyncssh
import pytest

from honeyshift import demo, report
from honeyshift.attack import TECHNIQUES
from honeyshift.cli import main
from honeyshift.services import Config, Honeypot
from honeyshift.store import Store


def live(test):
    """Run an async test body against a fresh honeypot."""
    def run(tmp_path):
        async def go():
            store = Store(tmp_path / "data")
            pot = Honeypot(store, Config(ssh_port=0, http_port=0, ftp_port=0, pasv_ports=(0, 0), delay=0))
            await pot.start()
            try:
                await asyncio.wait_for(test(store, pot, *pot.ports()), 40)
                assert not [e for e in store.events() if e["kind"] == "internal error"]
            finally:
                await pot.stop()
        asyncio.run(go())
    run.__name__ = test.__name__
    return run


def connect(port, user, password=None, **kw):
    return asyncssh.connect("127.0.0.1", port, username=user, password=password, known_hosts=None,
                            client_keys=kw.pop("client_keys", None), agent_path=None, config=None, **kw)


async def break_in(port, user="root"):
    for guess in ("one", "two", "three"):
        try:
            return await connect(port, user, guess)
        except asyncssh.PermissionDenied:
            pass
    raise AssertionError("never let in")


def fetch(port, path, data=None):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", data, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


@live
async def test_guesses_get_the_same_answer_every_time(store, pot, ssh, http, ftp):
    (await break_in(ssh)).close()
    (await connect(ssh, "root", "three")).close()
    for bad in ("one", "two"):
        with pytest.raises(asyncssh.PermissionDenied):
            await connect(ssh, "root", bad)


@live
async def test_http_ssh_and_ftp_show_one_world(store, pot, ssh, http, ftp):
    status, env = await asyncio.to_thread(fetch, http, "/.env")
    assert status == 200 and "DB_PASSWORD=" in env
    assert (await asyncio.to_thread(fetch, http, "/nope.txt"))[0] == 404
    conn = await break_in(ssh)
    assert (await conn.run("cat /var/www/html/.env")).stdout == env
    assert "No such file" in (await conn.run("cat /var/www/html/nope.txt")).stdout

    def use_ftp():
        f = ftplib.FTP()
        f.connect("127.0.0.1", ftp, 10)
        f.login("anonymous", "x@example.com")
        names = f.nlst()
        got = io.BytesIO()
        f.retrbinary("RETR README.txt", got.write)
        f.storbinary("STOR drop.txt", io.BytesIO(b"from ftp\n"))
        with pytest.raises(ftplib.error_perm):
            f.retrbinary("RETR ../../../etc/shadow", got.write)
        with pytest.raises(ftplib.error_perm):
            f.sendport("127.0.0.1", 9)
        f.quit()
        return names, got.getvalue()

    names, readme = await asyncio.to_thread(use_ftp)
    assert "README.txt" in names and b"Drop box" in readme
    assert (await conn.run("cat /srv/ftp/drop.txt")).stdout == "from ftp\n"
    conn.close()


@live
async def test_interactive_terminal_with_pivot(store, pot, ssh, http, ftp):
    conn = await break_in(ssh)
    p = await conn.create_process(term_type="xterm")

    async def until(text):
        return await asyncio.wait_for(p.stdout.readuntil(text), 10)

    await until("web01:~# ")
    p.stdin.write("cat /opt/app/.env\n")
    await until("web01:~# ")
    world = next(iter(store.live.values()))
    t = world.tokens[0]
    p.stdin.write(f"ssh {t['user']}@{t['target']}\n")
    await until("password: ")
    p.stdin.write(t["secret"] + "\n")
    after = await until("db01:~$ ")
    assert t["secret"] not in after  # passwords are not echoed
    p.stdin.write("exit\n")
    await until("web01:~# ")
    p.stdin.write("exit\n")
    await asyncio.wait_for(p.wait_closed(), 10)
    conn.close()
    assert any(e["kind"] == "honeytoken used" for e in store.events())


@live
async def test_stolen_key_works_at_the_front_door(store, pot, ssh, http, ftp):
    conn = await break_in(ssh)
    key = asyncssh.import_private_key((await conn.run("cat ~/.ssh/id_rsa")).stdout)
    conn.close()
    user = next(iter(store.live.values())).tokens[0]["user"]
    conn = await connect(ssh, user, client_keys=[key])
    assert (await conn.run("whoami")).stdout.strip() == user
    conn.close()
    assert [e["data"]["where"] for e in store.events() if e["kind"] == "honeytoken used"] == ["ssh login"]
    with pytest.raises(asyncssh.PermissionDenied):
        await connect(ssh, user, client_keys=[asyncssh.generate_private_key("ssh-ed25519")])


@live
async def test_stolen_secret_links_a_new_address(store, pot, ssh, http, ftp):
    thief = store.world_for("203.0.113.9")
    from honeyshift.shaper import Shaper
    Shaper(thief, lambda *a, **k: None).on_file_request(thief.entry, "/opt/app/.env")
    store.save(thief)
    t = thief.tokens[0]
    conn = await connect(ssh, t["user"], t["secret"])
    conn.close()
    assert store.world_for("127.0.0.1") is thief


@live
async def test_tunnels_are_refused_and_recorded(store, pot, ssh, http, ftp):
    conn = await break_in(ssh)
    with pytest.raises(asyncssh.ChannelOpenError):
        await conn.open_connection("127.0.0.1", http)
    with pytest.raises(asyncssh.ChannelOpenError):
        await conn.start_sftp_client()
    conn.close()
    assert any(e["kind"] == "tunnel refused" for e in store.events())


@live
async def test_http_attacks_and_admin_login(store, pot, ssh, http, ftp):
    assert (await asyncio.to_thread(fetch, http, "/%2e%2e/%2e%2e/%2e%2e/etc/passwd"))[0] == 400
    form = urllib.parse.urlencode({"username": "admin", "password": "x"}).encode()
    assert (await asyncio.to_thread(fetch, http, "/admin/", form))[0] == 401
    r, w = await asyncio.open_connection("127.0.0.1", http)
    w.write(b"\x00\xff garbage\r\n\r\n")
    await r.read()
    w.close()
    assert (await asyncio.to_thread(fetch, http, "/"))[0] == 200
    assert "T1190" in {t for e in store.events() for t in e["techniques"]}


@live
async def test_connection_limit(store, pot, ssh, http, ftp):
    held = [await asyncio.open_connection("127.0.0.1", ftp) for _ in range(pot.cfg.per_ip)]
    for r, _ in held:
        assert await r.readline()
    r, w = await asyncio.open_connection("127.0.0.1", ftp)
    assert await r.read() == b""
    for _, h in [(r, w), *held]:
        h.close()


def test_demo_report_and_restart(tmp_path, capsys):
    md, js = asyncio.run(demo.run(tmp_path / "data", tmp_path / "out", delay=0))
    text, layer = md.read_text("utf-8"), json.loads(js.read_text("utf-8"))
    for expected in ("host appeared", "honeytoken planted", "**Isolated**", "reverse shell"):
        assert expected in text
    assert "internal error" not in text
    assert layer["domain"] == "enterprise-attack" and layer["techniques"]
    assert all(t["techniqueID"] in TECHNIQUES for t in layer["techniques"])
    capsys.readouterr()
    assert main(["attackers", "--data", str(tmp_path / "data")]) == 0
    assert "isolated" in capsys.readouterr().out
    assert main(["report", "nobody", "--data", str(tmp_path / "data")]) == 1


def test_attacker_text_cannot_break_the_report(tmp_path):
    store = Store(tmp_path)
    w = store.world_for("203.0.113.1")
    store.emit(w, "203.0.113.1", "s", "ssh", "command", ("T1033",), line="id `x` | \x1b[31m <script>\n# fake", host="web01")
    text = report.markdown(store, w.attacker, store.events())
    assert "\x1b" not in text and "\n# fake" not in text and "`x`" not in text
