# tower-export

Extract `tool_export.json` (the save-state export written by The Tower on iPhone) from
your own Finder backup, and write it to a folder that other tools can read.

## Requirements

- macOS, Python 3.11+, standard library only (AES comes from the system's CommonCrypto
  via `ctypes`).
- A finished Finder backup of the iPhone in
  `~/Library/Application Support/MobileSync/Backup/`. Leave the game before you back up,
  so Auto Export refreshes the file.
- Full Disk Access for your terminal app if you get a permission error (System Settings >
  Privacy & Security > Full Disk Access), then restart the terminal.

The tool cannot start a backup: take it in Finder first.

## How it works

1. Picks the newest finished backup folder across all devices, skipping unfinished or unreadable ones. An iPad backup is chosen if it is the newest finished one.
2. If the backup is encrypted, decrypts its `Manifest.db` **in memory** with your backup
   password. The backup is only read, never modified.
3. Finds `Documents/tool_export.json` in The Tower's app domain, decrypts that one file,
   and writes it atomically to the output folder (mode 0600), keeping the phone's
   modified time.
4. Checks that the result is valid JSON. If it is not, it aborts with exit 9 and writes nothing, leaving any existing output untouched. It also leaves an existing output alone, with exit 8, if that file is newer than the copy in the backup or the backup records no modified time.

If the file is absent it stops and says so. It does not guess at other paths.

## Usage

The output folder must exist, so create it on first use:

```bash
mkdir -p "$HOME/Tower Exports"
python3 extract_tower_export.py
```

| Option | Meaning |
|---|---|
| `--out-dir DIR` | Output folder (default `~/Tower Exports`, must exist). |

You are asked for the backup password at the terminal. It is the **Finder backup
password**, not your iPhone passcode or your Mac login password. It is never read from an
environment variable, a file or a command-line argument. If you keep it in a password
manager, paste it at the prompt.

### Verifier

`verify.sh` runs the extractor and checks that the output exists and parses, and that the
backup was not modified. It takes no arguments; any argument prints a usage line and
exits 2.

Set `TOWER_OUT_DIR` to change the folder it checks, and `PYTHON` to choose the
interpreter (default `python3`, needs 3.11+).

If the modified time is not newer than the previous copy it prints a `STALE` note: the
same backup was extracted again, or the backup was not refreshed. A backup holding an
older copy than the one in the output folder makes the extractor stop with exit 8, so the
verifier reports `FAIL`.

```bash
bash verify.sh
```

### Exit codes

1 no backup, bad output folder, damaged `Manifest.plist`, unsupported system or Python version, or no terminal for the password, 3 file not in `Manifest.db`, or `Manifest.db` or the payload missing, 5 permission denied, 7 wrong password, damaged keybag or `Manifest.db`, or payload size not matching the Manifest, 8 the existing output is newer than the copy in the backup, or that copy has no modified time (left untouched; move or rename it to overwrite), 9 result is not valid JSON (the existing output is left untouched), 130 cancelled with Ctrl-C or Ctrl-D.

## Authorised use only

This tool decrypts a backup with the password you supply. Use it only on your own device
and your own backups. It does not bypass backup encryption, MDM policy, or any device
control: it cannot work without the backup password, and it does not turn encryption off.
Provided as is, with no warranty. You are responsible for how you use it.

## Licence

[PolyForm Noncommercial 1.0.0](LICENSE). The source is available and free for personal,
hobby, research, educational, charitable and other noncommercial use. This is not an
OSI-approved open source licence.

Commercial use, including using it as part of paid work for an employer or client,
needs a separate licence from the author. Open an issue at
https://github.com/incendiary/tower-export to ask.

## Tests and lint

```bash
python3 test_extract.py        # published AES vectors and synthetic backups
pip install -r requirements-dev.txt   # in a virtualenv
ruff check . && ruff format --check .
```

`test_extract.py` covers the crypto primitives, and runs both the unencrypted and the
encrypted path (keybag parsing, manifest and file decryption, metadata parsing, wrong
password) on synthetic backups. It also runs `verify.sh` against synthetic home folders.
The fixtures follow the format as the extractor
understands it, so a real backup run via `verify.sh` remains the end-to-end check.

## Roadmap

- [x] Secret and engagement-value review
- [x] Ruff for lint and format, with a pinned version
- [x] GitHub Actions: lint, self-check, secret scan
- [x] Licence (PolyForm Noncommercial 1.0.0)
- [x] First release (v1.0.0)
- [ ] Test the unencrypted-backup path on a real backup (covered by a synthetic
      fixture only and tested on encrypted backups only, so help is welcome; remove
      the device name and backup ID from any output before you post it)
