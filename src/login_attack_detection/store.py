"""The event log: one row for every login attempt."""

import hashlib
import sqlite3
from contextlib import closing
from pathlib import Path

from login_attack_detection.models import Telemetry

SCHEMA = """
CREATE TABLE IF NOT EXISTS login_events (
    id            INTEGER PRIMARY KEY,
    created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%d %H:%M:%f', 'now')),
    email         TEXT NOT NULL,
    known_account INTEGER NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('succeeded', 'failed')),
    ip            TEXT NOT NULL,
    device_id     TEXT NOT NULL,
    user_agent    TEXT NOT NULL,
    platform      TEXT NOT NULL,
    timezone      TEXT NOT NULL,
    screen        TEXT NOT NULL,
    webdriver     INTEGER NOT NULL,
    mouse_moves   INTEGER NOT NULL,
    key_presses   INTEGER NOT NULL,
    ms_to_submit  INTEGER NOT NULL
)
"""


def create(db: Path) -> None:
    """Create the event database if it does not exist."""
    db.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db)) as con, con:
        con.execute(SCHEMA)


def device_id(user_agent: str, telemetry: Telemetry) -> str:
    """A simple fingerprint: the same device properties give the same id."""
    parts = (user_agent, telemetry.platform, telemetry.timezone, telemetry.screen)
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


def record(
    db: Path, *, email: str, known: bool, ok: bool, ip: str, user_agent: str, telemetry: Telemetry
) -> None:
    """Save one attempt. The password is deliberately not a parameter."""
    row = {
        "email": email,
        "known_account": known,
        "status": "succeeded" if ok else "failed",
        "ip": ip,
        "device_id": device_id(user_agent, telemetry),
        "user_agent": user_agent,
        **telemetry.model_dump(),
    }
    columns = ", ".join(row)
    marks = ", ".join(f":{name}" for name in row)
    with closing(sqlite3.connect(db)) as con, con:
        con.execute(f"INSERT INTO login_events ({columns}) VALUES ({marks})", row)
