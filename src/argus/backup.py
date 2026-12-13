"""Argus's own backup: one encrypted file with everything a new install needs to
carry on as this one (design decision 10).

The data key in the volume is what unlocks every secret; lose the volume and
the secrets are gone. The export holds the settings, the secrets (opened,
then sealed again under the export's passphrase), the enrolled hosts, the
paused checks, and Argus's TLS certificate and key, so companions that pinned
it keep talking to the restored install. Check history and sessions are left out.

Taking one needs the admin password again and a passphrase of 12 characters
or more; the file is AES-256-GCM under a scrypt key from that passphrase.
Importing replaces this install's settings, secrets and hosts.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from argus.settings import Settings

FORMAT = "argus-export-v1"
TAKEN = "export.taken_at"
N, R, P = 2**15, 8, 1
MIN_N, MAX_N = 2**14, 2**18
MAX_R, MAX_P = 16, 4
ALLOWED_TLS = {"tls.crt", "tls.key"}
COMPANION_COLS = ("id", "name", "token_hash", "enrolled", "address", "read_only")
# Never carried over: what only made sense on the old install.
SKIP = {"github.manifest_state", "github.connect_error", TAKEN}


class BackupError(Exception):
    pass


def _key(passphrase: str, salt: bytes, n: int = N, r: int = R, p: int = P) -> bytes:
    return Scrypt(salt=salt, length=32, n=n, r=r, p=p).derive(passphrase.encode())


def export(settings: Settings, data_dir: Path, passphrase: str) -> bytes:
    db = settings.db
    plain = {
        "settings": {k: json.loads(v) for k, v in db.execute("SELECT key, value FROM settings")
                     if k not in SKIP and not k.startswith(("patch.request.", "adopt.request."))},
        "secrets": {k: settings.secret(k) for (k,) in db.execute("SELECT key FROM secrets")},
        "companions": [dict(zip((*COMPANION_COLS, "ignored"), row, strict=True))
                       for row in db.execute(
                           f"SELECT {', '.join(COMPANION_COLS)}, ignored FROM companions")],
        "pauses": [dict(r) for r in db.execute("SELECT * FROM pauses")],
        "tls": {name: (data_dir / name).read_text() for name in ("tls.crt", "tls.key")
                if (data_dir / name).is_file()},
    }
    salt, nonce = os.urandom(16), os.urandom(12)
    sealed = AESGCM(_key(passphrase, salt)).encrypt(
        nonce, json.dumps(plain).encode(), FORMAT.encode())
    b64 = lambda b: base64.b64encode(b).decode()  # noqa: E731
    return json.dumps({"format": FORMAT, "kdf": {"name": "scrypt", "n": N, "r": R, "p": P,
                                                 "salt": b64(salt)},
                       "nonce": b64(nonce), "data": b64(sealed)}, indent=1).encode()


def _valid_kdf(kdf: dict) -> tuple[bytes, int, int, int]:
    if not isinstance(kdf, dict) or kdf.get("name") != "scrypt":
        raise BackupError("this is not an Argus export")
    n, r, p = kdf.get("n"), kdf.get("r"), kdf.get("p")
    if (not isinstance(n, int) or isinstance(n, bool) or n < MIN_N or n > MAX_N
            or (n & (n - 1)) != 0):
        raise BackupError("this export has unsupported key parameters")
    if not isinstance(r, int) or isinstance(r, bool) or not 1 <= r <= MAX_R:
        raise BackupError("this export has unsupported key parameters")
    if not isinstance(p, int) or isinstance(p, bool) or not 1 <= p <= MAX_P:
        raise BackupError("this export has unsupported key parameters")
    salt = base64.b64decode(kdf["salt"])
    if not 16 <= len(salt) <= 64:
        raise BackupError("this is not an Argus export")
    return salt, n, r, p


def restore(settings: Settings, data_dir: Path, blob: bytes, passphrase: str) -> dict:
    try:
        f = json.loads(blob)
        if not isinstance(f, dict) or f.get("format") != FORMAT:
            raise BackupError("this is not an Argus export")
        salt, n, r, p = _valid_kdf(f["kdf"])
        nonce = base64.b64decode(f["nonce"])
        if len(nonce) != 12:
            raise BackupError("this is not an Argus export")
        key = _key(passphrase, salt, n, r, p)
        plain = json.loads(AESGCM(key).decrypt(nonce, base64.b64decode(f["data"]), FORMAT.encode()))
    except BackupError:
        raise
    except InvalidTag:
        raise BackupError("wrong passphrase, or the file was changed") from None
    except (ValueError, KeyError, TypeError):
        raise BackupError("this is not an Argus export") from None
    if (not isinstance(plain, dict) or not isinstance(plain.get("settings"), dict)
            or not isinstance(plain.get("secrets"), dict)
            or not isinstance(plain.get("companions"), list)
            or not isinstance(plain.get("tls"), dict)
            or not isinstance(plain.get("pauses", []), list)):
        raise BackupError("this export is damaged")
    tls_files: dict[str, str] = {}
    for name, text in plain["tls"].items():
        if name not in ALLOWED_TLS or not isinstance(text, str):
            raise BackupError("this export contains an unexpected TLS file")
        tls_files[name] = text
    # Validate companion and pause rows before mutating anything.
    comp_rows = []
    for c in plain["companions"]:
        if not isinstance(c, dict) or any(k not in c for k in COMPANION_COLS):
            raise BackupError("this export is damaged")
        comp_rows.append((tuple(c[k] for k in COMPANION_COLS), c.get("ignored"), c["id"]))
    pause_rows = []
    for pa in plain.get("pauses", []):
        if not isinstance(pa, dict):
            raise BackupError("this export is damaged")
        try:
            pause_rows.append((pa["name"], pa["reason"], pa["since"], pa["until"], pa["seen_down"]))
        except KeyError:
            raise BackupError("this export is damaged") from None
    sealed_secrets = []
    for k, v in plain["secrets"].items():
        if not isinstance(k, str):
            raise BackupError("this export is damaged")
        if v:
            nonce = os.urandom(12)
            sealed = nonce + settings._aead.encrypt(nonce, str(v).encode(), k.encode())
            sealed_secrets.append((k, base64.b64encode(sealed).decode()))
    db = settings.db
    with db:
        db.execute("DELETE FROM settings")
        db.execute("DELETE FROM secrets")
        db.execute("DELETE FROM companions")
        db.execute("DELETE FROM sessions")
        for k, v in plain["settings"].items():
            if v is not None:
                db.execute("INSERT OR REPLACE INTO settings VALUES (?, ?)", (k, json.dumps(v)))
        for k, sealed in sealed_secrets:
            db.execute("INSERT OR REPLACE INTO secrets VALUES (?, ?)", (k, sealed))
        for vals, ignored, cid in comp_rows:
            db.execute(f"INSERT INTO companions ({', '.join(COMPANION_COLS)}) VALUES "
                       f"({', '.join('?' * len(COMPANION_COLS))})", vals)
            if ignored is not None:  # older exports have none
                db.execute("UPDATE companions SET ignored = ? WHERE id = ?", (ignored, cid))
        if "pauses" in plain:
            db.execute("DELETE FROM pauses")
        for prow in pause_rows:
            db.execute("INSERT INTO pauses VALUES (?, ?, ?, ?, ?)", prow)
    restart = False
    for name, text in tls_files.items():
        path = data_dir / name
        if not path.exists() or path.read_text() != text:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as out:
                out.write(text)
            restart = True
    return {"hosts": len(plain["companions"]), "secrets": len(plain["secrets"]),
            "restart": restart}
