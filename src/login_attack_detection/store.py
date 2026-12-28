"""The event log: one row for every login attempt and one for the decision about it."""

import hashlib
import json
import sqlite3
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from login_attack_detection.models import Telemetry

if TYPE_CHECKING:
    from login_attack_detection.policies import Assessment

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
);
CREATE INDEX IF NOT EXISTS by_device ON login_events (device_id, created_at);
CREATE INDEX IF NOT EXISTS by_email ON login_events (email, created_at);
CREATE INDEX IF NOT EXISTS by_ip ON login_events (ip, created_at);
CREATE TABLE IF NOT EXISTS assessments (
    event_id  INTEGER PRIMARY KEY REFERENCES login_events (id),
    action    TEXT NOT NULL CHECK (action IN ('allow', 'challenge', 'deny')),
    policy    TEXT NOT NULL,
    bot_score INTEGER NOT NULL,
    ato_score INTEGER NOT NULL,
    signals   TEXT NOT NULL
);
CREATE VIEW IF NOT EXISTS event_log AS
SELECT e.id, e.created_at, e.email, e.status, e.device_id,
       a.action, a.policy, a.bot_score, a.ato_score, a.signals
FROM login_events AS e LEFT JOIN assessments AS a ON a.event_id = e.id;
"""


def create(db: Path) -> None:
    """Create the event database if it does not exist."""
    db.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db)) as con, con:
        con.executescript(SCHEMA)


def device_id(user_agent: str, telemetry: Telemetry) -> str:
    """A simple fingerprint: the same device properties give the same id."""
    parts = (user_agent, telemetry.platform, telemetry.timezone, telemetry.screen)
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:12]


def record(
    db: Path, *, email: str, known: bool, ok: bool, ip: str, user_agent: str,
    telemetry: Telemetry, at: datetime | None = None,
) -> int:
    """Save one attempt and return its id. The password is deliberately not a parameter."""
    moment = at or datetime.now(UTC)
    row = {
        "created_at": moment.strftime("%Y-%m-%d %H:%M:%S.") + f"{moment.microsecond // 1000:03d}",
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
        cursor = con.execute(f"INSERT INTO login_events ({columns}) VALUES ({marks})", row)
        return int(cursor.lastrowid or 0)


def save_assessment(db: Path, event_id: int, result: "Assessment") -> None:
    """Save the decision next to its event."""
    values = (event_id, result.action, result.policy, result.bot, result.ato, json.dumps(result.signals))
    with closing(sqlite3.connect(db)) as con, con:
        con.execute("INSERT INTO assessments VALUES (?, ?, ?, ?, ?, ?)", values)
