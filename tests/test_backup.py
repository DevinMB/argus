import json
import logging
import secrets

import pytest
from fastapi.testclient import TestClient
from test_auth import PASSWORD, sign_up

from argus import configsrc
from argus.alerts import TOKEN
from argus.app import create_app
from argus.runtime import Runtime

BOT = "123456:ABCDEFGHIJKLMNOPQRSTUVWXYZ_abcdef"
# Long enough that random base64 in a sealed export cannot contain it by chance.
TLS_KEY = "PLAINTEXT-TLS-KEY-SENTINEL"


def install(path, prober, caplog):
    path.mkdir()
    rt = Runtime(path / "absent.yml", path / "argus.db", prober=prober)
    return TestClient(create_app(rt, start_scheduler=False, tls_pin=None))


@pytest.fixture
def pair(tmp_path, prober, caplog):
    caplog.set_level(logging.WARNING, logger="argus")
    with install(tmp_path / "old", prober, caplog) as old:
        csrf = {"X-CSRF-Token": sign_up(old, caplog)["csrf"]}
        yield old, csrf, tmp_path, prober, caplog


def test_an_export_carries_secrets_hosts_and_the_signing_key_to_a_new_install(pair):
    old, csrf, tmp_path, prober, caplog = pair
    old.put("/api/alerts", headers=csrf, json={"telegram_token": BOT, "chat_id": "42"})
    code = old.post("/api/companions/codes", headers=csrf,
                    json={"url": "https://argus.lan", "name": "nas"}).json()["code"]
    me = old.post("/companion/enroll", json={"code": code, "hostname": "nas"}).json()
    (tmp_path / "old" / "tls.key").write_text(TLS_KEY)
    # A paused check goes along; the restored config still has the check.
    config = "checks:\n  - {name: ollama, kind: ping, target: h}\n"
    old.app.state.settings.set(configsrc.TEXT, config)
    old.app.state.rt.store.pause("ollama", "off for now", "resumed", 100.0)

    # Needs the password again, and a real passphrase.
    assert old.post("/api/export", headers=csrf, json={
        "password": "wrong password!", "passphrase": "a long passphrase"}).status_code == 403
    assert old.post("/api/export", headers=csrf, json={
        "password": PASSWORD, "passphrase": "short"}).status_code == 422
    r = old.post("/api/export", headers=csrf, json={
        "password": PASSWORD, "passphrase": "a long passphrase"})
    assert r.status_code == 200 and "argus-export-" in r.headers["content-disposition"]
    blob = r.text
    assert BOT not in blob and TLS_KEY not in blob and me["token"] not in blob  # sealed
    assert old.get("/api/start").json()["exported_at"] is not None

    caplog.clear()
    with install(tmp_path / "new", prober, caplog) as new:
        ncsrf = {"X-CSRF-Token": sign_up(new, caplog)["csrf"]}
        wrong_pw = new.post("/api/import", headers=ncsrf, json={
            "password": "wrong password!", "data": blob, "passphrase": "a long passphrase"})
        assert wrong_pw.status_code == 403
        bad = new.post("/api/import", headers=ncsrf, json={
            "password": PASSWORD, "data": blob, "passphrase": "nope"})
        assert bad.status_code == 400 and "wrong passphrase" in bad.json()["detail"]
        out = new.post("/api/import", headers=ncsrf,
                       json={"password": PASSWORD, "data": blob,
                             "passphrase": "a long passphrase"}).json()
        assert out == {"hosts": 1, "secrets": 2, "restart": True, "signed_out": True}
        assert new.app.state.settings.secret(TOKEN) == BOT
        assert (tmp_path / "new" / "tls.key").read_text() == TLS_KEY
        assert new.app.state.rt.store.pause_of("ollama")["reason"] == "off for now"
        # The host carries on: same token, replies signed with the same key.
        rep = new.post("/companion/report", headers={"Authorization": f"Bearer {me['token']}"},
                       json={"nonce": secrets.token_urlsafe(16)})
        assert rep.status_code == 200
        assert new.app.state.signer.public == me["public_key"]
        # Signed out: the exported install's password is the one now.
        assert new.post("/api/login", json={"password": PASSWORD}).status_code == 200
        assert json.loads(blob)["format"] == "argus-export-v1"


def test_export_and_import_are_admin_writes(pair):
    old, csrf, *_ = pair
    assert old.post("/api/export", json={"password": PASSWORD,
                                         "passphrase": "a long passphrase"}).status_code == 403
    assert old.post("/api/import", json={"password": PASSWORD,
                                         "data": "{}", "passphrase": "x"}).status_code == 403


def test_restore_rejects_bad_kdf_and_unexpected_tls_names(pair):
    import base64
    import os

    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from argus import backup

    old, csrf, tmp_path, *_ = pair
    r = old.post("/api/export", headers=csrf, json={
        "password": PASSWORD, "passphrase": "a long passphrase"})
    obj = json.loads(r.text)
    obj["kdf"]["n"] = 2**24
    bad_kdf = old.post("/api/import", headers=csrf, json={
        "password": PASSWORD, "data": json.dumps(obj), "passphrase": "a long passphrase"})
    assert bad_kdf.status_code == 400 and "key parameters" in bad_kdf.json()["detail"]

    # Craft a validly encrypted payload containing a disallowed tls filename;
    # existing settings must remain intact (atomic validation before wipe).
    salt, nonce = os.urandom(16), os.urandom(12)
    plain = {"settings": {}, "secrets": {}, "companions": [], "pauses": [],
             "tls": {"../escape": "bad"}}
    sealed = AESGCM(backup._key("a long passphrase", salt)).encrypt(
        nonce, json.dumps(plain).encode(), backup.FORMAT.encode())
    crafted = json.dumps({
        "format": backup.FORMAT,
        "kdf": {"name": "scrypt", "n": backup.N, "r": backup.R, "p": backup.P,
                "salt": base64.b64encode(salt).decode()},
        "nonce": base64.b64encode(nonce).decode(),
        "data": base64.b64encode(sealed).decode(),
    })
    bad_tls = old.post("/api/import", headers=csrf, json={
        "password": PASSWORD, "data": crafted, "passphrase": "a long passphrase"})
    assert bad_tls.status_code == 400 and "TLS file" in bad_tls.json()["detail"]
    assert not (tmp_path / "escape").exists()
    assert old.app.state.auth.needs_setup() is False
