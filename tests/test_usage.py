import logging
import re

import pytest
from fastapi.testclient import TestClient

from argus.app import create_app
from argus.runtime import Runtime

PASSWORD = "correct horse battery"  # noqa: S105 (a test password)


@pytest.fixture
def rt(config_file, tmp_path, prober, clock):
    return Runtime(config_file, tmp_path / "argus.db", prober=prober, clock=clock)


@pytest.fixture
def client(rt, caplog):
    caplog.set_level(logging.WARNING, logger="argus")
    with TestClient(create_app(rt, start_scheduler=False)) as c:
        yield c


def sign_up(client, caplog) -> str:
    logged = "\n".join(r.getMessage() for w in ("setup", "call") for r in caplog.get_records(w))
    code = re.findall(r"Setup code: (\S+)", logged)[-1]
    r = client.post("/api/setup", json={"code": code, "password": PASSWORD})
    return r.json()["csrf"]


def test_the_diary_is_off_until_the_owner_turns_it_on(client, caplog):
    csrf = sign_up(client, caplog)
    h = {"x-csrf-token": csrf}
    assert client.get("/api/usage").json()["on"] is False
    client.post("/api/usage/events", json={"events": [{"kind": "page", "page": "#/hosts"}]})
    client.put("/api/access", json={"view_requires_login": False}, headers=h)
    assert client.get("/api/usage/events").json()["entries"] == []

    v = client.put("/api/usage", json={"on": True}, headers=h).json()
    assert v["on"] and v["until"] - v["started"] == 21 * 86400


def test_it_keeps_pages_actions_errors_and_notes_but_never_a_body(client, caplog, clock):
    csrf = sign_up(client, caplog)
    h = {"x-csrf-token": csrf, "x-argus-page": "#/account"}
    client.put("/api/usage", json={"on": True}, headers=h)
    client.post("/api/usage/events", headers=h, json={"events": [
        {"kind": "page", "page": "#/hosts", "ms": 4200},
        {"kind": "note", "page": "#/hosts", "detail": "Where is the reboot button?"}]})
    # A failed change: the route, its status and its error, not the passwords sent.
    r = client.post("/api/password", headers=h,
                    json={"current": "wrong password here", "new": "a secret new one"})
    assert r.status_code >= 400
    client.post("/api/password", headers=h, json={"current": "x", "new": "hunter2-tiny"})
    entries = client.get("/api/usage/events").json()["entries"]
    kinds = [e["kind"] for e in entries]
    assert kinds == ["page", "note", "action", "action"]
    act = entries[2]
    assert act["name"] == "POST /api/password" and act["page"] == "#/account"
    assert client.get("/api/usage/events").json()["total"] == 4
    assert act["outcome"] == str(r.status_code) and act["detail"]
    text = repr(entries)
    for secret in ("wrong password here", "a secret new one", "hunter2-tiny"):
        assert secret not in text


def test_the_read_token_reads_the_diary_and_nothing_else(client, caplog, rt):
    csrf = sign_up(client, caplog)
    h = {"x-csrf-token": csrf}
    client.put("/api/usage", json={"on": True}, headers=h)
    token = client.post("/api/usage/token", headers=h).json()["token"]
    assert token.startswith("argu_")
    client.post("/api/logout", json={}, headers=h)
    client.cookies.clear()
    bearer = {"authorization": f"Bearer {token}"}
    assert client.get("/api/usage/events", headers=bearer).status_code == 200
    assert client.get("/api/usage/events").status_code == 401
    wrong = {"authorization": "Bearer argu_nope"}
    assert client.get("/api/usage/events", headers=wrong).status_code == 401
    assert client.get("/api/alerts", headers=bearer).status_code == 401
    assert client.put("/api/usage", json={"on": False}, headers=bearer).status_code == 401
    # The token cannot write to it either.
    r = client.post("/api/usage/events", headers=bearer,
                    json={"events": [{"kind": "page", "page": "#/checks"}]})
    assert r.status_code == 401


def test_it_stops_after_its_days_and_forgets_thirty_days_later(client, caplog, clock):
    csrf = sign_up(client, caplog)
    h = {"x-csrf-token": csrf}
    client.put("/api/usage", json={"on": True, "days": 2}, headers=h)
    client.post("/api/usage/events", headers=h, json={"events": [{"kind": "page", "page": "#/"}]})
    clock.now += 3 * 86400
    late = {"events": [{"kind": "page", "page": "#/late"}]}
    client.post("/api/usage/events", headers=h, json=late)
    v = client.get("/api/usage").json()
    assert v["on"] is False and v["entries"] == 1
    clock.now += 30 * 86400  # longer than a session, so ask the diary itself
    v = client.app.state.usage.view()
    assert v["entries"] == 0 and v["until"] is None
