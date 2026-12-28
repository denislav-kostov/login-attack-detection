"""Counters over time windows, written in SQL. Each one includes the current attempt."""

import sqlite3
from typing import NamedTuple

from login_attack_detection import settings as s

# :id is the current attempt. Later rows are ignored, so old events can be replayed.
FAILURES_PER_DEVICE = """
SELECT COUNT(*)
FROM login_events AS e JOIN login_events AS now ON now.id = :id
WHERE e.id <= now.id
  AND e.device_id = now.device_id
  AND e.status = 'failed'
  AND e.created_at >= strftime('%Y-%m-%d %H:%M:%f', now.created_at, '-' || :seconds || ' seconds')
"""

ACCOUNTS_PER_DEVICE = """
SELECT COUNT(DISTINCT e.email)
FROM login_events AS e JOIN login_events AS now ON now.id = :id
WHERE e.id <= now.id
  AND e.device_id = now.device_id
  AND e.created_at >= strftime('%Y-%m-%d %H:%M:%f', now.created_at, '-' || :seconds || ' seconds')
"""

FAILURES_PER_ACCOUNT = """
SELECT COUNT(*)
FROM login_events AS e JOIN login_events AS now ON now.id = :id
WHERE e.id <= now.id
  AND e.email = now.email
  AND e.status = 'failed'
  AND e.created_at >= strftime('%Y-%m-%d %H:%M:%f', now.created_at, '-' || :seconds || ' seconds')
"""

# A leaked list is full of people who never had an account here. The device does not matter.
UNKNOWN_EMAILS_PER_ADDRESS = """
SELECT COUNT(DISTINCT e.email)
FROM login_events AS e JOIN login_events AS now ON now.id = :id
WHERE e.id <= now.id
  AND e.ip = now.ip
  AND e.known_account = 0
  AND e.created_at >= strftime('%Y-%m-%d %H:%M:%f', now.created_at, '-' || :seconds || ' seconds')
"""

# Pauses between the last attempts of the device: LAG() reads the previous row.
RHYTHM = """
WITH recent AS (
    SELECT e.id, julianday(e.created_at) * 86400000 AS ms
    FROM login_events AS e JOIN login_events AS now ON now.id = :id
    WHERE e.id <= now.id
      AND e.device_id = now.device_id
      AND e.created_at >= strftime('%Y-%m-%d %H:%M:%f', now.created_at, '-' || :seconds || ' seconds')
    ORDER BY e.id DESC
    LIMIT :attempts
),
pauses AS (SELECT ms - LAG(ms) OVER (ORDER BY id) AS pause FROM recent)
SELECT COUNT(pause) + 1, MAX(pause) - MIN(pause) FROM pauses
"""

# Has this account logged in before, and ever from this device?
KNOWN_DEVICE = """
SELECT COUNT(*), COALESCE(SUM(e.device_id = now.device_id), 0)
FROM login_events AS e
JOIN login_events AS now ON now.id = :id
LEFT JOIN assessments AS a ON a.event_id = e.id
WHERE e.id < now.id
  AND e.email = now.email
  AND e.status = 'succeeded'
  AND COALESCE(a.action, 'allow') = 'allow'
"""


class Metrics(NamedTuple):
    """The counters of one attempt."""

    burst_failures: int
    accounts_per_device: int
    failures_per_account: int
    unknown_emails_per_address: int
    steady_rhythm: bool
    new_device: bool
    trusted_device: bool


def measure(con: sqlite3.Connection, event_id: int) -> Metrics:
    """Calculate every counter for one recorded attempt."""

    def one(sql: str, seconds: int = 0) -> tuple:
        values = {"id": event_id, "seconds": seconds, "attempts": s.RHYTHM_ATTEMPTS}
        return tuple(con.execute(sql, values).fetchone())

    attempts, spread = one(RHYTHM, s.RHYTHM_SECONDS)
    logins, from_this_device = one(KNOWN_DEVICE)
    return Metrics(
        burst_failures=one(FAILURES_PER_DEVICE, s.BURST_SECONDS)[0],
        accounts_per_device=one(ACCOUNTS_PER_DEVICE, s.STUFFING_SECONDS)[0],
        failures_per_account=one(FAILURES_PER_ACCOUNT, s.BRUTE_FORCE_SECONDS)[0],
        unknown_emails_per_address=one(UNKNOWN_EMAILS_PER_ADDRESS, s.LEAKED_LIST_SECONDS)[0],
        steady_rhythm=attempts >= s.RHYTHM_ATTEMPTS and spread <= s.RHYTHM_SPREAD_MS,
        new_device=logins > 0 and from_this_device == 0,
        trusted_device=from_this_device > 0,
    )
