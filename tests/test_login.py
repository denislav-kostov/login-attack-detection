"""Behaviour of the login site and of the events it records."""

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from login_attack_detection.main import create_app

TELEMETRY = {
    "platform": "MacIntel", "timezone": "Europe/Sofia", "screen": "1512x982",
    "webdriver": False, "mouse_moves": 40, "key_presses": 25, "ms_to_submit": 6200,
}


@pytest.fixture
def db(tmp_path: Path) -> Path:
    """Path of an empty event database."""
    return tmp_path / "events.db"


@pytest.fixture
def client(db: Path) -> TestClient:
    """A browser-like client of a fresh site."""
    return TestClient(create_app(db), headers={"user-agent": "test-browser"})


def login(client: TestClient, email: str, password: str, **changes: object):
    """Submit the login form, optionally with changed telemetry."""
    body = {"email": email, "password": password, "telemetry": TELEMETRY | changes}
    return client.post("/login", json=body)


def events(db: Path) -> list[sqlite3.Row]:
    """All recorded events, oldest first."""
    with sqlite3.connect(db) as con:
        con.row_factory = sqlite3.Row
        return con.execute("SELECT * FROM login_events ORDER BY id").fetchall()


def test_correct_password_is_recorded_as_succeeded(client, db):
    assert login(client, "anna@example.com", "anna-demo-1").status_code == 200
    assert [(e["email"], e["status"]) for e in events(db)] == [("anna@example.com", "succeeded")]


def test_unknown_account_and_wrong_password_look_the_same_outside(client, db):
    wrong = login(client, "anna@example.com", "nope")
    unknown = login(client, "nobody@example.com", "nope")
    assert (wrong.status_code, wrong.json()) == (unknown.status_code, unknown.json())
    assert wrong.status_code == 401
    assert [e["known_account"] for e in events(db)] == [1, 0]


def test_email_is_normalised(client, db):
    assert login(client, " Anna@Example.com ", "anna-demo-1").status_code == 200
    assert events(db)[0]["email"] == "anna@example.com"


def test_same_device_keeps_its_id_and_another_device_gets_a_new_one(client, db):
    login(client, "anna@example.com", "nope")
    login(client, "boris@example.com", "nope", mouse_moves=0)
    login(client, "boris@example.com", "nope", screen="800x600")
    first, same, other = [e["device_id"] for e in events(db)]
    assert first == same != other


def test_password_is_never_stored(client, db):
    login(client, "anna@example.com", "secret-marker-123")
    assert b"secret-marker-123" not in db.read_bytes()


@pytest.mark.parametrize("bad", [{"mouse_moves": -1}, {"mouse_moves": "40"}, {"extra": 1}])
def test_invalid_telemetry_is_rejected_and_not_recorded(client, db, bad):
    assert login(client, "anna@example.com", "anna-demo-1", **bad).status_code == 422
    assert events(db) == []


def test_login_page_is_served(client):
    page = client.get("/")
    assert page.status_code == 200 and "<form" in page.text


def test_denied_attempt_answers_the_same_for_right_and_wrong_password(client):
    for _ in range(10):
        login(client, "anna@example.com", "nope")
    wrong = login(client, "anna@example.com", "nope")
    right = login(client, "anna@example.com", "anna-demo-1")
    assert (wrong.status_code, wrong.json()) == (right.status_code, right.json())
    assert right.status_code == 403


def test_every_event_gets_a_decision(client, db):
    login(client, "anna@example.com", "anna-demo-1")
    with sqlite3.connect(db) as con:
        assert con.execute("SELECT action, policy FROM event_log").fetchall() == [("allow", "default")]
