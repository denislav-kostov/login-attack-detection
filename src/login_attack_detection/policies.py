"""Signals, two risk scores and six policies for one login attempt."""

import sqlite3
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Literal, NamedTuple

from login_attack_detection import settings as s
from login_attack_detection.metrics import Metrics, measure

Action = Literal["allow", "challenge", "deny"]


class Facts(NamedTuple):
    """What a policy may look at."""

    signals: frozenset[str]
    bot: int
    ato: int
    password_ok: bool
    trusted_device: bool


class Policy(NamedTuple):
    """A condition and the action returned when it matches."""

    name: str
    action: Action
    matches: Callable[[Facts], bool]


class Assessment(NamedTuple):
    """The decision about one attempt and the reasons for it."""

    action: Action
    policy: str
    bot: int
    ato: int
    signals: tuple[str, ...]


SIGNALS = (
    "automation_browser", "headless_browser", "no_key_presses", "fast_submit", "steady_rhythm",
    "new_device", "burst_failures", "many_accounts_per_device", "many_failures_per_account",
    "many_unknown_emails",
)

# Clues that a program, not a person, is making the attempts.
AUTOMATION = {"automation_browser", "headless_browser", "steady_rhythm"}


def looks_stolen(f: Facts) -> bool:
    """A working password that its owner is probably not the one using."""
    automated = s.CHALLENGE_AUTOMATED_LOGIN and "automation_browser" in f.signals
    return f.password_ok and (automated or f.ato >= s.CHALLENGE_SCORE)


# Checked from top to bottom. The first match decides.
POLICIES = (
    Policy("burst", "deny", lambda f: "burst_failures" in f.signals),
    Policy(
        "credential_stuffing", "deny",
        lambda f: "many_accounts_per_device" in f.signals and bool(AUTOMATION & f.signals),
    ),
    Policy("obvious_bot", "deny", lambda f: f.bot >= s.BOT_DENY_SCORE),
    Policy(
        "leaked_list", "challenge",
        lambda f: "many_unknown_emails" in f.signals and not f.trusted_device,
    ),
    Policy("brute_force", "challenge", lambda f: "many_failures_per_account" in f.signals),
    Policy("stolen_password", "challenge", looks_stolen),
)


def find_signals(event: sqlite3.Row, metrics: Metrics) -> frozenset[str]:
    """The ten yes/no findings about an attempt."""
    found = {
        "automation_browser": bool(event["webdriver"]),
        "headless_browser": "headless" in event["user_agent"].lower(),
        "no_key_presses": event["key_presses"] == 0,
        "fast_submit": event["ms_to_submit"] < s.FAST_SUBMIT_MS,
        "new_device": metrics.new_device,
        "burst_failures": metrics.burst_failures >= s.BURST_FAILURES,
        "many_accounts_per_device": metrics.accounts_per_device >= s.STUFFING_ACCOUNTS,
        "many_failures_per_account": metrics.failures_per_account >= s.BRUTE_FORCE_FAILURES,
        "many_unknown_emails": metrics.unknown_emails_per_address >= s.LEAKED_LIST_EMAILS,
        "steady_rhythm": metrics.steady_rhythm,
    }
    return frozenset(name for name in SIGNALS if found[name])


def score(signals: frozenset[str], points: dict[str, int]) -> int:
    """Add the points of the present signals, at most 100."""
    return min(100, sum(points.get(name, 0) for name in signals))


def assess(db: Path, event_id: int) -> Assessment:
    """Decide what to do with one recorded attempt."""
    with closing(sqlite3.connect(db)) as con:
        con.row_factory = sqlite3.Row
        event = con.execute("SELECT * FROM login_events WHERE id = ?", (event_id,)).fetchone()
        metrics = measure(con, event_id)
    signals = find_signals(event, metrics)
    bot = score(signals, s.BOT_POINTS)
    ato = score(signals, s.ATO_POINTS) if event["known_account"] else 0
    facts = Facts(signals, bot, ato, event["status"] == "succeeded", metrics.trusted_device)
    hit = next((p for p in POLICIES if p.matches(facts)), None)
    return Assessment(
        action=hit.action if hit else "allow",
        policy=hit.name if hit else "default",
        bot=bot,
        ato=ato,
        signals=tuple(sorted(signals)),
    )
