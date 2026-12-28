"""Replay recorded attempts through the current policies without changing anything."""

import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from login_attack_detection import store
from login_attack_detection.policies import assess


def main() -> None:
    """Print what the policies would decide for every recorded attempt."""
    db = Path(sys.argv[1] if len(sys.argv) > 1 else "data/events.db")
    store.create(db)
    with closing(sqlite3.connect(db)) as con:
        rows = con.execute("SELECT id, created_at, email, status FROM login_events ORDER BY id").fetchall()
    print(f"{'id':>4}  {'time':12}  {'email':24}{'password':11}{'action':10}{'policy':20}{'bot':>4}{'ato':>5}  signals")
    for event_id, at, email, status in rows:
        r = assess(db, event_id)
        print(
            f"{event_id:>4}  {at[11:]:12}  {email[:22]:24}{status:11}{r.action:10}{r.policy:20}"
            f"{r.bot:>4}{r.ato:>5}  {', '.join(r.signals)}"
        )


if __name__ == "__main__":
    main()
