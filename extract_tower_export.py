#!/usr/bin/env python3
"""Extract The Tower's tool_export.json from the newest iPhone backup.

Read-only on the backup. An encrypted backup is decrypted in memory; only
tool_export.json is written out (default ~/Tower Exports, see --out-dir).
Standard library only: AES comes from macOS CommonCrypto via ctypes.

The backup password (the Finder backup password, not the iPhone passcode) is
typed at the terminal.

Exit codes are listed in the README.
"""

import argparse
import ctypes
import getpass
import hashlib
import json
import os
import plistlib
import sqlite3
import struct
import sys
from datetime import datetime
from pathlib import Path
from xml.parsers.expat import ExpatError

BACKUPS = Path.home() / "Library/Application Support/MobileSync/Backup"
NAME = "tool_export.json"
DOMAIN = "AppDomain-com.TechTreeGames.TheTower"
REL = "Documents/" + NAME


def die(code, msg):
    print(msg, file=sys.stderr)
    sys.exit(code)


if sys.platform != "darwin":
    die(1, "macOS only: this tool needs the system CommonCrypto library.")
if sys.version_info < (3, 11):  # noqa: UP036 - macOS ships 3.9 as /usr/bin/python3
    v = sys.version_info
    die(1, f"Python 3.11 or newer is required (this is {v[0]}.{v[1]}).")

_cc = ctypes.CDLL("/usr/lib/system/libcommonCrypto.dylib")
_u32, _sz, _buf = ctypes.c_uint32, ctypes.c_size_t, ctypes.c_char_p
_pz, _vp = ctypes.POINTER(_sz), ctypes.c_void_p
_cc.CCCrypt.argtypes = [_u32] * 3 + [_buf, _sz, _buf, _buf, _sz, _vp, _sz, _pz]
_cc.CCSymmetricKeyUnwrap.argtypes = [_u32, _buf, _sz, _buf, _sz, _buf, _sz, _buf, _pz]


def aes_cbc_decrypt(key, data):
    """AES-256-CBC, zero IV, no padding removal (iOS backup convention)."""
    out = ctypes.create_string_buffer(len(data))
    moved = ctypes.c_size_t()
    # op 1 = decrypt, alg 0 = AES, options 0 = CBC without padding
    rc = _cc.CCCrypt(
        1,
        0,
        0,
        key,
        len(key),
        bytes(16),
        data,
        len(data),
        out,
        len(data),
        moved,
    )
    if rc:
        raise ValueError(f"CCCrypt failed ({rc})")
    return ctypes.string_at(out, moved.value)


def aes_unwrap(kek, wrapped):
    """RFC 3394 AES key unwrap; raises ValueError on a bad key."""
    out = ctypes.create_string_buffer(len(wrapped))
    n = ctypes.c_size_t(len(wrapped))
    rc = _cc.CCSymmetricKeyUnwrap(
        1, b"\xa6" * 8, 8, kek, len(kek), wrapped, len(wrapped), out, n
    )
    if rc:
        raise ValueError(f"unwrap failed ({rc})")
    return ctypes.string_at(out, n.value)


def class_keys(manifest, password):
    """Parse BackupKeyBag and unwrap the class keys with the password."""
    blob, attrs, classes, cur = manifest["BackupKeyBag"], {}, [], None
    i = 0
    while i + 8 <= len(blob):
        tag = blob[i : i + 4]
        n = struct.unpack(">I", blob[i + 4 : i + 8])[0]
        val = blob[i + 8 : i + 8 + n]
        i += 8 + n
        if tag == b"UUID" and b"UUID" in attrs:
            cur = {}
            classes.append(cur)
        elif tag in (b"CLAS", b"WRAP") and cur is not None:
            cur[tag] = struct.unpack(">I", val)[0]
        elif tag == b"WPKY" and cur is not None:
            cur[tag] = val
        elif cur is None:
            attrs[tag] = val
    pw = password.encode()
    if b"DPIC" in attrs:
        pw = hashlib.pbkdf2_hmac(
            "sha256", pw, attrs[b"DPSL"], struct.unpack(">I", attrs[b"DPIC"])[0], 32
        )
    kek = hashlib.pbkdf2_hmac(
        "sha1", pw, attrs[b"SALT"], struct.unpack(">I", attrs[b"ITER"])[0], 32
    )
    # WRAP bit 2 = wrapped with the passcode-derived key; bit 1 needs the device
    return {
        c[b"CLAS"]: aes_unwrap(kek, c[b"WPKY"])
        for c in classes
        if c.get(b"WRAP", 0) & 2 and b"WPKY" in c
    }


def unwrap_with_class(keys, blob):
    """blob = 4-byte little-endian class + 40-byte wrapped key."""
    cls = struct.unpack("<I", blob[:4])[0]
    return aes_unwrap(keys[cls], blob[4:])


def newest_backup():
    rows = []
    for d in BACKUPS.iterdir():
        try:  # stat, not is_file: Python 3.14+ turns PermissionError into False
            (d / "Manifest.plist").stat()
        except NotADirectoryError:
            continue  # a stray file such as .DS_Store
        except FileNotFoundError:
            print(f"  skipped (no Manifest.plist, unfinished?): {d.name}")
            continue
        try:
            state = plistlib.loads((d / "Status.plist").read_bytes())["SnapshotState"]
            if state != "finished":
                print(f"  skipped (state {state}): {d.name}")
                continue
            info = plistlib.loads((d / "Info.plist").read_bytes())
            when, name = info["Last Backup Date"], info.get("Device Name", "?")
            if not isinstance(when, datetime):
                raise TypeError("Last Backup Date is not a date")
        except PermissionError:
            raise  # exit 5 with the Full Disk Access advice, not "no backups"
        except (
            OSError,
            KeyError,
            ValueError,
            TypeError,
            AttributeError,
            ExpatError,
        ) as e:
            print(f"  skipped ({type(e).__name__}: {e}): {d.name}")
            continue
        rows.append((when, d, name))
    if not rows:
        die(1, "No backups found: make a Finder backup of the iPhone first.")
    rows.sort(key=lambda r: r[0])
    print("Backups (UTC):")
    for when, d, name in rows:
        print(f"  {when:%Y-%m-%d %H:%M}  {d.name}  {name}")
    print(f"Chosen: {rows[-1][1].name}")
    return rows[-1][1]


def open_manifest(backup, manifest, password):
    """Return (sqlite connection, class keys); the backup is never written."""
    if not manifest.get("IsEncrypted"):
        # as_uri() percent-encodes the spaces in "Application Support"
        uri = f"{(backup / 'Manifest.db').as_uri()}?mode=ro&immutable=1"
        return sqlite3.connect(uri, uri=True), {}
    print("Deriving keys (takes several seconds)...")
    try:
        keys = class_keys(manifest, password)
        key = unwrap_with_class(keys, manifest["ManifestKey"])
        data = aes_cbc_decrypt(key, (backup / "Manifest.db").read_bytes())
    except (ValueError, KeyError, struct.error, OverflowError):
        die(
            7,
            "Could not unlock or decrypt the backup: wrong password, "
            "or unexpected format.",
        )
    if not data.startswith(b"SQLite format 3\x00"):
        die(7, "Manifest.db did not decrypt to SQLite: wrong password?")
    # trim to the length the header declares (drops any cipher padding)
    page = struct.unpack(">H", data[16:18])[0]
    if page == 1:  # SQLite stores 65536, which does not fit in 16 bits, as 1
        page = 65536
    size = page * struct.unpack(">I", data[28:32])[0]
    data = data[:size] if 0 < size <= len(data) else data
    # WAL-mode files cannot be opened from memory ("unable to open database
    # file"); mark it rollback-journal. Safe: this is our private copy.
    if data[18:20] == b"\x02\x02":
        data = data[:18] + b"\x01\x01" + data[20:]
    con = sqlite3.connect(":memory:")
    con.deserialize(data)
    return con, keys


def mbfile(blob):
    """(EncryptionKey or None, Size, LastModified) from a Files.file plist."""
    p = plistlib.loads(blob)
    objs = p["$objects"]
    root = objs[p["$top"]["root"].data]
    ek = root.get("EncryptionKey")
    return (
        objs[ek.data]["NS.data"] if ek else None,
        root.get("Size"),
        root.get("LastModified"),
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument(
        "--out-dir",
        default="~/Tower Exports",
        help="folder for tool_export.json (default: %(default)s)",
    )
    args = ap.parse_args()
    out_dir = Path(args.out_dir).expanduser()
    if not out_dir.is_dir():
        die(1, f"Output folder does not exist: {out_dir}")
    out = out_dir / NAME
    os.umask(0o077)  # the plaintext export is readable by this user only
    try:
        BACKUPS.stat()
    except (FileNotFoundError, NotADirectoryError):
        die(1, f"No backup folder at {BACKUPS}")
    backup = newest_backup()
    try:
        manifest = plistlib.loads((backup / "Manifest.plist").read_bytes())
        if not isinstance(manifest, dict):
            raise ValueError("not a dictionary")
    except (ValueError, AttributeError, ExpatError) as e:
        die(1, f"Manifest.plist in {backup.name} is damaged: {e}")
    try:
        (backup / "Manifest.db").open("rb").close()
    except FileNotFoundError:
        die(3, f"Manifest.db is missing from backup {backup.name}.")
    password = ""
    if manifest.get("IsEncrypted"):
        print("Backup is encrypted: decrypting in memory.")
        # without a terminal getpass falls back to reading stdin, with echo
        if not (sys.stdin and sys.stdin.isatty()):
            die(1, "A terminal is required to type the backup password.")
        password = getpass.getpass("Backup password: ")
    try:
        con, keys = open_manifest(backup, manifest, password)
        row = con.execute(
            "SELECT fileID, file FROM Files WHERE domain = ? AND relativePath = ?",
            (DOMAIN, REL),
        ).fetchone()
    except (sqlite3.Error, struct.error):
        die(7, "Manifest.db is damaged or the password is wrong.")
    if not row:
        die(
            3,
            f"{REL} not found in {DOMAIN} in backup {backup.name}.\n"
            "Only the newest finished backup is read: back up the iPhone that has "
            "the game in Finder, then run again.",
        )
    fid, blob = row
    print(f"  match: {DOMAIN} | {REL} | {fid}")
    try:
        ekey, size, mtime = mbfile(blob)
    except (ValueError, LookupError, AttributeError, TypeError, ExpatError) as e:
        die(7, f"The Manifest.db record for {NAME} is damaged: {e!r}")
    try:
        data = (backup / fid[:2] / fid).read_bytes()
    except FileNotFoundError:
        die(3, f"{NAME} is listed in Manifest.db but its payload file is missing.")
    if ekey:
        try:
            data = aes_cbc_decrypt(unwrap_with_class(keys, ekey), data)
        except (ValueError, KeyError, struct.error) as e:
            die(7, f"Could not decrypt {NAME}: {e!r}")
        if size is None:
            die(3, f"{NAME} has no Size in Manifest.db; cannot strip padding.")
        if len(data) < size:
            die(7, f"{NAME} decrypted to {len(data)} bytes, Manifest says {size}.")
        data = data[:size]
    elif size is not None and len(data) != size:
        die(7, f"{NAME} is {len(data)} bytes, Manifest says {size}.")
    try:
        j = json.loads(data)
    except ValueError:
        die(9, f"{NAME} is not valid JSON (wrong key or truncated); {out} not changed.")
    try:
        # with no modified time in the record the age is unknown: keep the old file
        if out.exists() and (not mtime or out.stat().st_mtime > mtime):
            die(
                8,
                f"{out} is newer than the copy in this backup, or that copy has no "
                "modified time; not changed. Move or rename it to overwrite.",
            )
        tmp = out.with_name(f".{NAME}.tmp")
        try:
            # a new file every time: never follow a symlink or keep an old file's mode
            tmp.unlink(missing_ok=True)
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            with os.fdopen(os.open(tmp, flags, 0o600), "wb") as f:
                f.write(data)
            if mtime:
                os.utime(tmp, (mtime, mtime))
            os.replace(tmp, out)  # atomic: a reader never sees a half-written file
        finally:
            tmp.unlink(missing_ok=True)
    except PermissionError as e:
        # not Full Disk Access: that advice is for reading the backup
        die(
            5,
            f"Cannot write to {out_dir}: {e}\n"
            "Check the folder's permissions and this terminal's access under Files "
            "and Folders, or choose another with --out-dir.",
        )
    st = out.stat()
    print(
        f"Wrote {out}: {st.st_size} bytes, modified "
        f"{datetime.fromtimestamp(st.st_mtime):%Y-%m-%d %H:%M:%S}"
    )
    keys = f", keys {list(j)[:10]}" if isinstance(j, dict) else ""
    print(f"valid JSON: top-level {type(j).__name__}{keys}")


if __name__ == "__main__":
    try:
        main()
    except PermissionError as e:
        die(
            5,
            f"Permission denied: {e}\nGrant Full Disk Access to this terminal app "
            "(System Settings > Privacy & Security > Full Disk Access), "
            "then restart it.",
        )
    except (KeyboardInterrupt, EOFError):
        die(130, "\nCancelled.")
