"""Crypto self-check against published vectors: python3 test_extract.py"""

import ctypes
import hashlib
import os
import plistlib
import pty
import shutil
import sqlite3
import struct
import subprocess
import sys
import tempfile
import types
from datetime import datetime
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import extract_tower_export as x

# RFC 3394 section 4.6: 256-bit KEK, 256-bit key (40 bytes wrapped, as in iOS keybags)
kek = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
wrapped = bytes.fromhex(
    "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"
)
assert x.aes_unwrap(kek, wrapped) == bytes.fromhex(
    "00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F"
)

# NIST SP 800-38A F.1.6 (ECB-AES256) block 1; with a zero IV, CBC block 1 equals ECB
key = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
ct = bytes.fromhex("f3eed1bdb5d2a03c064b5a7e3db181f8")
assert x.aes_cbc_decrypt(key, ct) == bytes.fromhex("6bc1bee22e409f96e93d7e117393172a")

# a corrupted wrap must raise, not return garbage
try:
    x.aes_unwrap(kek, wrapped[:-1] + b"\x00")
    raise SystemExit("bad unwrap was accepted")
except ValueError:
    pass

# --- encrypted path: a synthetic encrypted backup through main() ---
# Helpers are the inverse of the extractor's own; the key values are arbitrary.
x._cc.CCSymmetricKeyWrap.argtypes = x._cc.CCSymmetricKeyUnwrap.argtypes


def wrap(kek, key):
    out, n = ctypes.create_string_buffer(40), ctypes.c_size_t(40)
    iv = b"\xa6" * 8
    assert not x._cc.CCSymmetricKeyWrap(1, iv, 8, kek, 32, key, 32, out, n)
    return out.raw


def encrypt(key, data):
    data += bytes(-len(data) % 16)
    n = len(data)
    out, moved = ctypes.create_string_buffer(n), ctypes.c_size_t()
    assert not x._cc.CCCrypt(0, 0, 0, key, 32, bytes(16), data, n, out, n, moved)
    return out.raw


def mbfile_blob(size, mtime, ekey=None):
    root, objs = {"Size": size, "LastModified": mtime}, ["$null"]
    if ekey:
        root["EncryptionKey"] = plistlib.UID(2)
    objs += [root, {"NS.data": ekey or b""}]
    top = {"root": plistlib.UID(1)}
    return plistlib.dumps({"$objects": objs, "$top": top}, fmt=plistlib.FMT_BINARY)


def tlv(tag, val):
    val = struct.pack(">I", val) if isinstance(val, int) else val
    return tag + struct.pack(">I", len(val)) + val


def make_backup(tmp, manifest, info, fid, blob, stored, db=None, wal=False):
    """Folder with the three plists, a Files row and the payload; returns (bk, out)."""
    bk, out = tmp / "backups" / "UDID", tmp / "out"
    (bk / fid[:2]).mkdir(parents=True)
    out.mkdir()
    for name, value in {
        "Manifest": manifest,
        "Status": {"SnapshotState": "finished"},
        "Info": {"Last Backup Date": datetime(2026, 1, 1)} | info,
    }.items():
        (bk / f"{name}.plist").write_bytes(plistlib.dumps(value))
    con = sqlite3.connect(db or bk / "Manifest.db")
    if wal:
        con.execute("PRAGMA journal_mode=WAL")
    con.execute("CREATE TABLE Files(fileID, domain, relativePath, flags, file)")
    con.execute("INSERT INTO Files VALUES(?,?,?,1,?)", (fid, x.DOMAIN, x.REL, blob))
    con.commit()
    con.close()  # checkpoints the WAL into the main file
    (bk / fid[:2] / fid).write_bytes(stored)
    x.BACKUPS = tmp / "backups"
    sys.argv = ["x", "--out-dir", str(out)]
    return bk, out


def exit_code():
    try:
        x.main()
    except SystemExit as e:
        return e.code
    return 0


def check_encrypted(tmp):
    fid, payload, when = "cd" + "0" * 38, b'{"encrypted": true}', 1700000001
    assert len(payload) % 16  # so the Size trim matters

    # keybag: header, a device-only class (must be skipped), then classes 3 and 4
    ck3, ck4, mkey, fkey = (bytes([n]) * 32 for n in (3, 4, 5, 6))
    pw = hashlib.pbkdf2_hmac("sha256", b"right", b"D" * 20, 3, 32)
    kek = hashlib.pbkdf2_hmac("sha1", pw, b"S" * 20, 2, 32)
    header = [(b"UUID", b"H" * 16), (b"WRAP", 0), (b"SALT", b"S" * 20)]
    header += [(b"ITER", 2), (b"DPIC", 3), (b"DPSL", b"D" * 20)]
    bag = b"".join(tlv(*a) for a in header)
    for cls, how, wpky in (
        (1, 1, bytes(40)),
        (3, 2, wrap(kek, ck3)),
        (4, 3, wrap(kek, ck4)),
    ):
        bag += tlv(b"UUID", bytes([cls]) * 16) + tlv(b"CLAS", cls)
        bag += tlv(b"WRAP", how) + tlv(b"WPKY", wpky)

    blob = mbfile_blob(len(payload), when, struct.pack("<I", 3) + wrap(ck3, fkey))
    manifest = {
        "IsEncrypted": True,
        "BackupKeyBag": bag,
        "ManifestKey": struct.pack("<I", 4) + wrap(ck4, mkey),
    }
    bk, out = make_backup(
        tmp,
        manifest,
        {"Device Name": "Test"},
        fid,
        blob,
        encrypt(fkey, payload),
        db=tmp / "plain.db",
        wal=True,
    )
    plain = (tmp / "plain.db").read_bytes()
    assert plain[18:20] == b"\x02\x02"
    # 16 spare bytes: the extractor must trim to the size the header declares
    (bk / "Manifest.db").write_bytes(encrypt(mkey, plain + bytes(16)))

    x.getpass.getpass = lambda prompt: "wrong"
    sys.stdin = types.SimpleNamespace(isatty=lambda: False)
    assert exit_code() == 1  # no terminal: refuse rather than read stdin
    sys.stdin = types.SimpleNamespace(isatty=lambda: True)
    try:
        x.main()
        raise SystemExit("wrong password was accepted")
    except SystemExit as e:
        assert e.code == 7, e.code
    assert not list(out.iterdir())

    x.getpass.getpass = lambda prompt: "right"
    x.main()
    assert (out / x.NAME).read_bytes() == payload
    assert int((out / x.NAME).stat().st_mtime) == when
    con, _ = x.open_manifest(bk, manifest, "right")
    assert con.serialize() == plain[:18] + b"\x01\x01" + plain[20:]

    # damaged data exits with a documented code, not a traceback
    junk = plain[:100] + b"\xff" * (len(plain) - 100)  # valid header, bad pages
    for bad in (junk, plain[:16]):
        (bk / "Manifest.db").write_bytes(encrypt(mkey, bad))
        assert exit_code() == 7
    manifest = plistlib.loads((bk / "Manifest.plist").read_bytes())
    manifest["ManifestKey"] = b""
    (bk / "Manifest.plist").write_bytes(plistlib.dumps(manifest))
    assert exit_code() == 7
    (bk / "Manifest.db").unlink()
    assert exit_code() == 3
    (bk / "Manifest.plist").write_bytes(b"<?xml version='1.0'?><plist><dict>")
    assert exit_code() == 1
    (bk / "Manifest.plist").write_bytes(plistlib.dumps([1]))  # valid, but not a dict
    assert exit_code() == 1


with tempfile.TemporaryDirectory() as d:
    check_encrypted(Path(d))
# --- end of encrypted path ---

# unencrypted path: a synthetic backup run through main() end to end
tmp = Path(tempfile.mkdtemp())
fid, payload, when = "ab" + "0" * 38, b'{"a": 1}', 1700000000
bk, out = make_backup(
    tmp, {"IsEncrypted": False}, {}, fid, mbfile_blob(len(payload), when), payload
)
x.main()
assert (out / "tool_export.json").read_bytes() == payload
assert int((out / "tool_export.json").stat().st_mtime) == when

# a planted symlink at the temp path is replaced, not followed
victim = tmp / "victim"
victim.write_bytes(b"untouched")
victim.chmod(0o666)
(out / ".tool_export.json.tmp").symlink_to(victim)
x.main()
assert victim.read_bytes() == b"untouched"
assert not (out / "tool_export.json").is_symlink()
assert (out / "tool_export.json").stat().st_mode & 0o777 == 0o600

# a pre-created 0666 temp file does not pass its mode on
(out / ".tool_export.json.tmp").touch()
(out / ".tool_export.json.tmp").chmod(0o666)
x.main()
assert (out / "tool_export.json").stat().st_mode & 0o777 == 0o600

# an empty or damaged file record
for bad in (b"", plistlib.dumps({})):
    with sqlite3.connect(bk / "Manifest.db") as db:
        db.execute("UPDATE Files SET file = ?", (bad,))
    db.close()
    assert exit_code() == 7

# safe output: bad results must not clobber a good export or leave a temp file
good = (out / "tool_export.json").read_bytes()


def run_main(data, size):
    (bk / "ab" / fid).write_bytes(data)
    x.mbfile = lambda blob: (None, size, when)
    try:
        x.main()
    except SystemExit as e:
        return e.code
    return 0


assert run_main(b"not json", 8) == 9  # non-JSON: exit 9, output untouched
assert (out / "tool_export.json").read_bytes() == good
assert run_main(b'{"a": 1}', 99) == 7  # Size does not match the payload
assert (out / "tool_export.json").read_bytes() == good
assert not (out / ".tool_export.json.tmp").exists()

# an older backup must not replace a newer export
os.utime(out / "tool_export.json", (when + 60, when + 60))
assert run_main(b'{"old": 1}', 10) == 8
assert (out / "tool_export.json").read_bytes() == good
assert (out / "tool_export.json").stat().st_mtime == when + 60
os.utime(out / "tool_export.json", (when, when))
assert run_main(b'{"old": 1}', 10) == 0  # the same modified time still writes
# backup selection: unusable folders are skipped, the newest finished one wins
bks = Path(tempfile.mkdtemp())


def fake(name, state, year, info=True):
    d = bks / name
    d.mkdir()
    (d / "Manifest.plist").write_bytes(plistlib.dumps({}))
    (d / "Status.plist").write_bytes(plistlib.dumps({"SnapshotState": state}))
    if info:
        (d / "Info.plist").write_bytes(
            plistlib.dumps({"Last Backup Date": datetime(year, 1, 1)})
        )


fake("old", "finished", 2024)
fake("newer-unfinished", "inProgress", 2026)
fake("no-info", "finished", 2026, info=False)
x.BACKUPS = bks
(bks / "bad-xml").mkdir()
for name in ("Manifest", "Status", "Info"):
    (bks / "bad-xml" / f"{name}.plist").write_bytes(b"<?xml version='1.0'?><plist>")
assert x.newest_backup().name == "old"

# an unreadable plist is a permission problem (exit 5), not "no backups"
home = Path(tempfile.mkdtemp())
bks = home / "Library/Application Support/MobileSync/Backup"
bks.mkdir(parents=True)
fake("locked", "finished", 2026)
(bks / "locked" / "Info.plist").chmod(0)
run = subprocess.run(
    [sys.executable, x.__file__, "--out-dir", str(home)],
    env={"HOME": str(home)},
    capture_output=True,
    text=True,
)
assert run.returncode == 5, run
assert "Full Disk Access" in run.stderr

# a backup folder we may not enter is also exit 5
# (Python 3.14+ is_file() would say False)
(bks / "locked" / "Info.plist").chmod(0o600)
(bks / "locked").chmod(0)
run = subprocess.run(
    [sys.executable, x.__file__, "--out-dir", str(home)],
    env={"HOME": str(home)},
    capture_output=True,
    text=True,
)
(bks / "locked").chmod(0o700)
assert run.returncode == 5, run
assert "Full Disk Access" in run.stderr


def run_as_home(home, out=None):
    return subprocess.run(
        [sys.executable, x.__file__, "--out-dir", str(out or home)],
        env={"HOME": str(home)},
        capture_output=True,
        text=True,
    )


# a Backup folder that can be listed but not searched, and a denied parent: both exit 5
(bks / "locked").chmod(0o700)
bks.chmod(0o400)
assert run_as_home(home).returncode == 5
bks.chmod(0o700)
mobilesync = bks.parent
mobilesync.chmod(0)
assert run_as_home(home).returncode == 5
mobilesync.chmod(0o700)

# stray files and dangling symlinks beside a good backup are skipped, not fatal
fake("good", "finished", 2027)
(bks / ".DS_Store").write_bytes(b"")
(bks / "dangling").symlink_to(home / "nowhere")
(bks / "locked").chmod(0o700)
(bks / "locked" / "Info.plist").chmod(0o600)
(bks / "locked").rename(bks.parent / "locked-away")
x.BACKUPS = bks
assert x.newest_backup().name == "good"

# plists of the wrong shape are skipped too, even if they claim to be newest
finished, dated = (
    {"SnapshotState": "finished"},
    {"Last Backup Date": datetime(2030, 1, 1)},
)
for n, (status, info) in enumerate(
    (
        ([1], dated),
        (finished, [1]),
        (finished, "text"),
        (finished, {"Last Backup Date": "2030"}),
    )
):
    fake(f"odd{n}", "finished", 2030)
    (bks / f"odd{n}" / "Status.plist").write_bytes(plistlib.dumps(status))
    (bks / f"odd{n}" / "Info.plist").write_bytes(plistlib.dumps(info))
    assert x.newest_backup().name == "good", (status, info)
    shutil.rmtree(bks / f"odd{n}")

# verify.sh and Ctrl-C, each against a synthetic HOME
VERIFY = str(Path(x.__file__).with_name("verify.sh"))


def script(path, body):
    path.parent.mkdir(exist_ok=True)
    path.write_text("#!/bin/sh\n" + body + "\n")
    path.chmod(0o755)
    return str(path)


def verify_home(manifest):
    """Synthetic HOME with one backup; returns (home, Backup folder, env)."""
    home = Path(tempfile.mkdtemp())
    blob = mbfile_blob(len(payload), when)
    make_backup(home, manifest, {}, fid, blob, payload)
    ms = home / "Library/Application Support/MobileSync/Backup"
    ms.parent.mkdir(parents=True)
    (home / "backups").rename(ms)
    (home / "out").rename(home / "Tower Exports")
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "PYTHON": sys.executable}
    return home, ms, env


def verify(env):
    r = subprocess.run(["/bin/bash", VERIFY], env=env, capture_output=True, text=True)
    return r.stdout + r.stderr


def ctrl_c_at_prompt(argv, env):
    pid, fd = pty.fork()
    if not pid:
        os.execve(argv[0], argv, env)
    seen, sent = b"", False
    while True:
        try:
            chunk = os.read(fd, 1024)
        except OSError:
            chunk = b""
        if not chunk:
            break
        seen += chunk
        if not sent and b"Backup password: " in seen:
            sent = os.write(fd, b"\x03")
    os.waitpid(pid, 0)
    os.close(fd)
    return seen.decode()


# a newest backup without the game names itself and says what to do
home, ms, env = verify_home({"IsEncrypted": False})
with sqlite3.connect(ms / "UDID" / "Manifest.db") as db:
    db.execute("DELETE FROM Files")
db.close()
run = run_as_home(home, home / "Tower Exports")
assert run.returncode == 3, run
assert "in backup UDID" in run.stderr and "back up" in run.stderr, run.stderr

# an unwritable output folder is not blamed on Full Disk Access
home, ms, env = verify_home({"IsEncrypted": False})
(home / "Tower Exports").chmod(0o500)
run = run_as_home(home, home / "Tower Exports")
(home / "Tower Exports").chmod(0o700)
assert run.returncode == 5, run
assert "Cannot write" in run.stderr, run.stderr
assert "Full Disk Access" not in run.stderr, run.stderr

results = {}

home, ms, env = verify_home({"IsEncrypted": False})
(ms / "UDID").rename(home / "elsewhere")
(ms / "UDID").symlink_to(home / "elsewhere")
env["PYTHON"] = script(
    home / "bin/python",
    f'"{sys.executable}" "$@"; rc=$?\n'
    f'[ "$1" = -I ] && echo x >> "{ms}/UDID/{fid[:2]}/{fid}"\nexit $rc',
)
results["change under a symlinked device folder"] = "CHANGED" in verify(env)

home, ms, env = verify_home({"IsEncrypted": False})
ms.rename(home / "disk")
ms.symlink_to(home / "disk")
results["symlinked Backup folder"] = "VERIFIER: PASS" in verify(env)

home, ms, env = verify_home({"IsEncrypted": False})
script(home / "bin/stat", "echo $$")  # stands in for GNU stat, which differs each run
env["PATH"] = f"{home}/bin:{env['PATH']}"
results["another stat first on PATH"] = "VERIFIER: PASS" in verify(env)

home, ms, env = verify_home({"IsEncrypted": True})
argv = [sys.executable, x.__file__, "--out-dir", str(home / "Tower Exports")]
results["Ctrl-C, extractor"] = "Traceback" not in ctrl_c_at_prompt(argv, env)
script(home / "bin/mktemp", 'mkdir "$HOME/verify-tmp" && echo "$HOME/verify-tmp"')
env["PATH"] = f"{home}/bin:{env['PATH']}"
seen = ctrl_c_at_prompt(["/bin/bash", VERIFY], env)
results["Ctrl-C, verify.sh"] = "Traceback" not in seen
results["Ctrl-C leaves no temp folder"] = not (home / "verify-tmp").exists()

assert all(results.values()), results
print("ok")
