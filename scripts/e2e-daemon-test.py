#!/usr/bin/env python3
"""End-to-end test of `enclave-glass-gui --daemon` and windows attaching to it.

Runs the real binaries on a made-up Stage 1 history in a private directory. The account files are
unparsable on purpose, so the live bridge never contacts Apple. Incoming messages come from a
scripted bridge, and `notify-send` is replaced by a recorder.

Environment: BIN_DIR (default: build/), RENDER=0 skips the window screenshots, TIME_SCALE stretches
the time limits (for emulated runs).
"""
import fcntl
import json
import os
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN_DIR = Path(os.environ.get("BIN_DIR", ROOT / "build")).resolve()
RENDER = os.environ.get("RENDER", "1") != "0"
SCALE = float(os.environ.get("TIME_SCALE", "1"))
BODY = "Dinner at eight, the usual table"
ME, SAM, KIM = "mailto:me@example.com", "tel:+15550101234", "tel:+15550105678"

FAKE_BRIDGE = r'''#!/usr/bin/env python3
"""Bridge stand-in: reports a connected account and forwards wire lines dropped into a folder."""
import json, os, signal, socket, sys, time
arg = lambda n: sys.argv[sys.argv.index(n) + 1]
path, state = arg("--socket"), arg("--state-dir")
def end(*_):
    open(os.path.join(state, "order.log"), "a").write("bridge\n")
    os.unlink(path)
    os._exit(0)
signal.signal(signal.SIGTERM, end)
s = socket.socket(socket.AF_UNIX)
os.umask(0o177)
s.bind(path); s.listen(1)
c, _ = s.accept()
c.sendall((json.dumps({"v": 1, "kind": "engine_ready", "self_handle": "mailto:me@example.com",
    "pq3_active": True, "sep_baa_active": False, "sms_relay_available": False, "connection": "connected"}) + "\n").encode())
c.settimeout(0.05)
inbox = os.path.join(state, "inbox")
pending = b""
while True:
    for name in sorted(os.listdir(inbox)) if os.path.isdir(inbox) else []:
        if name.endswith(".json"):
            p = os.path.join(inbox, name)
            c.sendall(open(p, "rb").read() + b"\n"); os.unlink(p)
    try:
        pending += c.recv(65536)
    except TimeoutError:
        continue
    *lines, pending = pending.split(b"\n")
    for line in filter(None, lines):
        open(os.path.join(state, "commands.log"), "ab").write(line + b"\n")
        m = json.loads(line)
        if m["kind"] in ("send_message", "retry_message"):
            c.sendall((json.dumps({"v": 1, "kind": "send_confirmed", "id": m["id"], "chat_id": m["chat_id"],
                "client_temp_guid": m.get("client_temp_guid") or m["guid"], "wire_guid": "WIRE-1", "service": m.get("service", "imessage")}) + "\n").encode())
'''


def png(w, h, rgb):
    chunk = lambda t, d: struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    rows = (b"\0" + bytes(rgb) * w) * h
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")


def make_history(state):
    state.mkdir(mode=0o700)
    (state / "attachments").mkdir()
    (state / "attachments" / "photo-1.png").write_bytes(png(320, 240, (250, 20, 220)))
    (state / "secret.png").write_bytes(png(320, 240, (20, 250, 20)))
    now = time.time_ns()

    def msg(guid, chat, sender, text, age_s, files=()):
        return {
            "guid": guid, "chat_id": chat, "sender": sender, "text": text, "subject": None,
            "timestamp_ns": now - age_s * 10**9, "is_from_me": sender == ME, "verified": True,
            "reply_to_guid": None, "effect_id": None, "is_audio_message": False, "reactions": [], "edits": [],
            "unsent": False, "delivered_by": [], "read_by": [], "played_by": [],
            "attachments": [{"guid": f"at_{i}_{guid}", "filename": n, "mime_type": "image/png", "uti": "public.png",
                             "mmcs_url": None, "mmcs_owner": None, "size": 900, "local_path": p}
                            for i, (n, p) in enumerate(files)],
        }

    msgs = [
        msg("A1", SAM, SAM, "Here is the view", 7200),
        msg("A2", SAM, SAM, "\ufffc", 7100, [("view.png", str(state / "attachments" / "photo-1.png"))]),
        msg("A3", SAM, SAM, "\ufffc", 7000, [("trick.png", "../secret.png/..")]),
        msg("B1", KIM, KIM, "Old news", 90000),
    ]
    chat = lambda h, last: {"id": h, "display_name": None, "participants": [h, ME], "group_version": None,
                            "group_photo_guid": None, "last_message_ns": last, "unread_count": 0}
    files = {
        "store.json": {
            "schema_version": 1, "peer_devices": {}, "sync_tokens_b64": {},
            "conversations": {SAM: chat(SAM, msgs[2]["timestamp_ns"]), KIM: chat(KIM, msgs[3]["timestamp_ns"])},
            "messages": {m["guid"]: m for m in msgs},
        },
        "contacts.json": {SAM: {"uri": SAM, "display_name": "Sam Rivera", "nickname": None, "avatar_path": None, "color_seed": 1}},
        "ui_state.json": {"pinned_chat_ids": [], "muted_chat_ids": [KIM], "appearance": "Dark", "drafts": {}},
        "config.json": {"default_handle": ME},
    }
    for name, data in files.items():
        (state / name).write_text(json.dumps(data))
        (state / name).chmod(0o600)


def check(ok, what):
    if not ok:
        raise SystemExit(f"FAILED: {what}")
    print(f"[PASS] {what}")


def until(limit, probe):
    end = time.monotonic() + limit * SCALE
    while time.monotonic() < end:
        v = probe()
        if v:
            return v
        time.sleep(0.02)
    return probe()


def rpc(sock, **request):
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5 * SCALE)
            s.connect(str(sock))
            s.sendall(json.dumps(request).encode() + b"\n")
            return json.loads(s.makefile().readline())
    except (OSError, ValueError):
        return None


def alive(pid):
    try:
        return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def cmdline(pid):
    try:
        return open(f"/proc/{pid}/cmdline", "rb").read()
    except OSError:
        return b""


class Box:
    def __init__(self, base, name, bin_dir):
        self.run, self.state, self.bin_dir = base / f"{name}-run", base / f"{name}-state", bin_dir
        self.run.mkdir(mode=0o700)
        self.dir = self.run / "enclave-stage2"
        self.sock = self.dir / "imagent.sock"
        self.notes = base / f"{name}-notes.txt"
        tools = base / f"{name}-tools"
        tools.mkdir()
        (tools / "notify-send").write_text(f'#!/bin/sh\nprintf "%s|" "$@" >> "{self.notes}"\necho >> "{self.notes}"\n')
        (tools / "notify-send").chmod(0o755)
        self.env = {**os.environ, "XDG_RUNTIME_DIR": str(self.run), "PATH": f"{tools}:{os.environ['PATH']}", "TZ": "UTC"}
        for k in ("DISPLAY", "WAYLAND_DISPLAY", "LIVE_STATE_DIR", "IMSG_HANDLE", "DBUS_SESSION_BUS_ADDRESS"):
            self.env.pop(k, None)
        make_history(self.state)
        self.proc = None

    def gui(self, *args):
        return [str(self.bin_dir / "enclave-glass-gui"), "--bin-dir", str(self.bin_dir), "--state-dir", str(self.state), *args]

    def daemon(self):
        self.proc = subprocess.Popen(self.gui("--daemon"), env=self.env, stderr=open(self.state / "service.err", "a"))
        return self.proc

    def pids(self):
        """The running daemons of this box, imagent first."""
        found = []
        for p in filter(str.isdigit, os.listdir("/proc")):
            args = cmdline(p).split(b"\0")
            for rank, (program, sock) in enumerate([("enclave-imagent", "imagent.sock"), ("enclave-crypto-bridge", "bridge.sock")]):
                if alive(p) and str(self.dir / sock).encode() in args and any(a.endswith(program.encode()) for a in args):
                    found.append((rank, int(p)))
        return [p for _, p in sorted(found)]

    def snapshot(self, chat=SAM):
        return rpc(self.sock, op="get_snapshot", chat_id=chat, limit=50) or {}

    def ready(self):
        return len(self.pids()) == 2 and (rpc(self.sock, op="status") or {}).get("ok") is True

    def end(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        for p in self.pids():
            if alive(p):
                os.kill(p, signal.SIGKILL)


def test_supervision(box):
    print("--- background service on the real bridge")
    for f in ("push_identity.json", "ids_cert.der", "ids_key.der", "msg_ec.der", "msg_rsa.der"):
        (box.state / f).write_bytes(b"not a credential")
    box.daemon()
    check(until(30, box.ready), "the service answers on enclave-stage2/imagent.sock")
    mode = lambda p: oct(p.stat().st_mode & 0o777)
    check(mode(box.dir) == "0o700" and mode(box.sock) == "0o600" and mode(box.dir / "bridge.sock") == "0o600",
          "runtime directory is 0700 and both sockets are 0600")
    check(mode(box.state / "enclave-stage2.db") == "0o600", "the message store is 0600")
    imagent, bridge = box.pids()
    snap = box.snapshot()
    check(any(m["text"] == "Here is the view" for m in snap["messages"]), "the Stage 1 history was imported")
    check("photo-1.png" in json.dumps(snap) and "secret" not in json.dumps(snap),
          "a saved picture is linked by its bare name, a path outside the folder is not")

    def held():
        with open(box.state / "session.lock") as f:
            try:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return False
            except BlockingIOError:
                return True
    check(held(), "the bridge owns session.lock, so Stage 1 cannot run beside it")

    second = subprocess.Popen(box.gui("--daemon"), env=box.env, stderr=subprocess.DEVNULL)
    time.sleep(1)
    check(second.poll() is None and box.pids() == [imagent, bridge], "a second service waits and starts nothing")
    second.send_signal(signal.SIGTERM)
    check(second.wait(10 * SCALE) == 0, "the waiting service ends on SIGTERM")

    if RENDER:
        out = box.state / "window.png"
        for _ in range(2):
            r = subprocess.run(box.gui("--live", "--screenshot", str(out)), env=box.env, capture_output=True, text=True, timeout=120)
            check(r.returncode == 0, f"a window opens on the running service {r.stderr[-300:] if r.returncode else ''}")
        check(box.pids() == [imagent, bridge] and alive(imagent) and alive(bridge),
              "windows used the running daemons and left them running")

    os.kill(imagent, signal.SIGKILL)
    check(until(30, lambda: len(box.pids()) == 2 and box.pids()[0] != imagent and box.ready()), "a killed imagent is replaced")
    imagent, bridge2 = box.pids()
    check(bridge2 == bridge and alive(bridge), "the bridge and its connection survived that")
    os.kill(bridge, signal.SIGKILL)
    check(until(40, lambda: not {imagent, bridge} & set(box.pids()) and box.ready()), "a killed bridge is replaced")
    old = box.pids()

    box.proc.kill()
    box.proc.wait()
    check(box.pids() == old, "(service killed hard, its daemons are left over)")
    box.daemon()
    check(until(40, lambda: box.ready() and len(box.pids()) == 2 and not set(old) & set(box.pids())), "a new service recovers")
    check(not any(alive(p) for p in old), "and retires the leftovers first")

    # Killed again and again while it starts: whatever was spawned is found and retired.
    for i in range(12):
        box.proc.kill()
        box.proc.wait()
        box.daemon()
        time.sleep(0.015 * i * SCALE)
    check(until(40, lambda: box.ready()), "a service killed during its start leaves nothing in the way")
    check(until(5, lambda: len(box.pids()) == 2), "exactly one pair of daemons runs")

    pids = box.pids()
    begin = time.monotonic()
    box.proc.send_signal(signal.SIGTERM)
    code = box.proc.wait(20 * SCALE)
    check(code == 0, f"SIGTERM ends the service cleanly ({time.monotonic() - begin:.2f} s, exit code {code})")
    check(not any(alive(p) for p in pids), "no daemon is left")
    check(not box.sock.exists() and not (box.dir / "bridge.sock").exists(), "no socket is left")
    check(not held(), "session.lock is free again")
    log = (box.state / "enclave-stage2.log").read_text()
    check("was killed" not in log, "no daemon had to be killed")
    check("view" not in log and "Old news" not in log, "the log has no message text")


def test_messages(box, base):
    print("--- incoming messages from a scripted bridge")
    fake = base / "fake-bin"
    fake.mkdir()
    for f in box.bin_dir.iterdir():
        if f.name.startswith("enclave-") and f.name != "enclave-crypto-bridge":
            (fake / f.name).symlink_to(f)
    (fake / "enclave-crypto-bridge").write_text(FAKE_BRIDGE)
    (fake / "enclave-crypto-bridge").chmod(0o755)
    box.bin_dir = fake
    inbox = box.state / "inbox"
    inbox.mkdir()
    box.daemon()
    check(until(30, box.ready), "the service runs")
    check(until(10, lambda: box.snapshot().get("connection") == "connected"), "the connection is reported to windows")
    n = 0

    def deliver(chat, sender, text, age_s=0):
        nonlocal n
        n += 1
        guid = f"IN-{n}"
        wire = {
            "v": 1, "kind": "incoming_wire", "guid": guid, "chat_id": chat, "sender": sender,
            "is_from_me": sender == ME, "service": "imessage", "timestamp_ns": time.time_ns() - age_s * 10**9,
            "encryption": "ngm_ec", "signature_verified": True, "replay_sender_key": f"imessage:{sender}",
            "replay_counter": n, "participants": [chat],
            "payload_json": json.dumps({"v": 1, "kind": "text", "body": {"text": text, "spans": []}}),
        }
        (inbox / f"{n}.tmp").write_text(json.dumps(wire))
        (inbox / f"{n}.tmp").rename(inbox / f"{n}.json")
        ok = until(10, lambda: any(m["guid"] == guid for m in box.snapshot(chat).get("messages", [])))
        check(ok, f"message {n} is stored and visible to windows")

    notes = lambda: box.notes.read_text().splitlines() if box.notes.exists() else []
    begin = time.monotonic()
    deliver(SAM, SAM, BODY)
    check(until(5, lambda: len(notes()) == 1), f"a new message shows a notification ({time.monotonic() - begin:.2f} s)")
    check(notes()[0] == f"-a|Enclave|-i|enclave-messages|--|Sam Rivera|{BODY}|", "it names the contact and the text")
    deliver(KIM, KIM, "muted chat")
    deliver(SAM, ME, "sent from another device")
    with open(box.dir / "gui_focused.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_SH)
        deliver(SAM, SAM, "window has the focus")
        time.sleep(0.5 * SCALE)
    check(len(notes()) == 1, "none for a muted chat, an own message, or while a window has the focus")
    deliver(SAM, SAM, "a & b <i>")
    check(until(5, lambda: len(notes()) == 2) and notes()[1].endswith("|a &amp; b &lt;i&gt;|"), "markup is escaped")

    if RENDER:
        new, hello = "tel:+351912345678", "Hello from a new chat"
        events = box.state / "compose.jsonl"
        events.write_text("\n".join(map(json.dumps, [
            {"type": "key", "key": "n", "ctrl": True, "alt": False, "shift": False},
            {"type": "text", "s": "+351 912 345 678"},
            {"type": "key", "key": "Enter", "ctrl": False, "alt": False, "shift": False},
            {"type": "text", "s": hello},
            {"type": "key", "key": "Enter", "ctrl": False, "alt": False, "shift": False},
            {"type": "tick"},
        ])))
        out = box.state / "sent.png"
        r = subprocess.run(box.gui("--live", "--events", str(events), "--screenshot", str(out)), env=box.env,
                           capture_output=True, text=True, timeout=120)
        check(r.returncode == 0, "a window composes a message to a new address")
        sent = [m for m in map(json.loads, (box.state / "commands.log").read_text().splitlines()) if m["kind"] == "send_message"]
        commands = [json.loads(line) for line in (box.state / "commands.log").read_text().splitlines()]
        sent = [(m["chat_id"], m["text"], m["recipients"]) for m in commands if m["kind"] in ("send_message", "retry_message")]
        check(sent == [(new, hello, [new])], "the bridge is asked to send it once")
        check(not any(m["kind"] == "sync_read_state" for m in commands), "nothing is marked read without the focus")
        until(5, lambda: any(m["guid"] == "WIRE-1" for m in box.snapshot(new).get("messages", [])))
        got = [m for m in box.snapshot(new).get("messages", []) if m["text"] == hello]
        check(len(got) == 1 and got[0]["guid"] == "WIRE-1" and got[0]["delivery"] == "sent", "the chat shows it as sent")
        deliver(SAM, SAM, "unread until somebody looks")
        focus = box.state / "focus.jsonl"
        focus.write_text('{"type": "focus", "focused": true}\n{"type": "tick"}\n')
        r = subprocess.run(box.gui("--live", "--events", str(focus), "--screenshot", str(out)), env=box.env,
                           capture_output=True, text=True, timeout=120)
        check(r.returncode == 0 and until(5, lambda: "sync_read_state" in (box.state / "commands.log").read_text()),
              "a focused window marks the open chat read")
        if os.environ.get("KEEP_SCREENSHOT"):
            shutil.copy(out, os.environ["KEEP_SCREENSHOT"])

    box.proc.send_signal(signal.SIGTERM)
    check(box.proc.wait(20 * SCALE) == 0, "the service ends")
    logs = "".join(p.read_text() for p in box.state.glob("enclave-stage2.log*"))
    check(not any(t in logs for t in (BODY, "Hello from", "muted chat", "another device", "a & b")), "the log has no message text")
    check((box.state / "order.log").read_text() == "bridge\n", "the bridge got SIGTERM and finished by itself")


def main():
    if not (BIN_DIR / "enclave-glass-gui").exists():
        raise SystemExit(f"no binaries in {BIN_DIR}")
    parent = Path(os.environ.get("XDG_RUNTIME_DIR") or tempfile.gettempdir())
    parent.mkdir(parents=True, exist_ok=True)
    # Short: socket paths are limited to 107 bytes.
    base = Path(tempfile.mkdtemp(prefix="ed.", dir=parent))
    boxes = []
    ok = False
    try:
        boxes.append(Box(base, "a", BIN_DIR))
        test_supervision(boxes[0])
        boxes.append(Box(base, "b", BIN_DIR))
        test_messages(boxes[1], base)
        ok = True
        print("ALL DAEMON CHECKS PASSED")
    finally:
        for b in boxes:
            b.end()
            if not ok and (log := b.state / "enclave-stage2.log").exists():
                sys.stderr.write(f"=== {log.name}\n" + "\n".join(log.read_text().splitlines()[-30:]) + "\n")
        if ok or not os.environ.get("KEEP_FAILED"):
            shutil.rmtree(base, ignore_errors=True)


if __name__ == "__main__":
    main()
