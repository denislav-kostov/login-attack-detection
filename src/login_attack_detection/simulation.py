"""One made-up day: 200 ordinary people and two bots, replayed through the policies.

The behaviour is an assumption, not real data. It was written without looking at the thresholds.
"""

import argparse
import random
import tempfile
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import NamedTuple

from login_attack_detection import store
from login_attack_detection.models import Telemetry
from login_attack_detection.policies import assess

PEOPLE = {
    "ordinary": 60,          # logs in, sometimes with one typo
    "password_manager": 30,  # the form is filled in and sent at once
    "forgot_password": 20,   # tries many old passwords
    "impatient": 5,          # keeps pressing Enter on a wrong password
    "family_computer": 15,   # five people on each computer
    "office": 30,            # one address and only five laptop models
    "new_phone": 10,         # first login from a new device
    "mobile_network": 30,    # share one address with the hiding bot
}
BOTS = ("simple_bot", "hiding_bot")
SHARED_ADDRESS = "10.9.0.2"
MORNING = datetime(2026, 12, 28, 9, 0, 0)
CHROME = "Mozilla/5.0 Chrome/161.0 Safari/537.36"


class Attempt(NamedTuple):
    """One login attempt and who really made it."""

    at: datetime
    group: str
    actor: str
    email: str
    known: bool
    ok: bool
    ip: str
    user_agent: str
    telemetry: Telemetry
    history: bool = False


class Row(NamedTuple):
    """What happened to one group. A person counts once, under the strictest action."""

    actors: int
    challenged: int
    denied: int
    attempts: int
    stopped_attempts: int
    logins: int


def device(rng: random.Random) -> str:
    """A screen size that stands for one device."""
    return f"{rng.randint(360, 3840)}x{rng.randint(640, 2160)}"


def typed(rng: random.Random, screen: str, **changes: object) -> Telemetry:
    """A person who types; on a phone there is no mouse."""
    values = {
        "platform": "any", "timezone": "Europe/Sofia", "screen": screen, "webdriver": False,
        "mouse_moves": 0 if rng.random() < 0.4 else rng.randint(10, 400),
        "key_presses": rng.randint(18, 45), "ms_to_submit": rng.randint(4000, 20000),
    }
    return Telemetry(**values | changes)


def filled(rng: random.Random, screen: str) -> Telemetry:
    """A password manager fills the form."""
    return typed(rng, screen, key_presses=rng.choice((0, 0, 1)), ms_to_submit=rng.randint(250, 2500))


def enter_again(rng: random.Random, screen: str) -> Telemetry:
    """Enter pressed again on a form that is already filled in."""
    return typed(rng, screen, mouse_moves=0, key_presses=1, ms_to_submit=rng.randint(110, 400))


def person(rng: random.Random, group: str, number: int) -> list[Attempt]:
    """Yesterday's normal login and everything this person does this morning."""
    actor = f"{group}-{number}"
    screen = device(rng)
    ip = f"10.1.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
    if group == "family_computer":
        screen, ip = f"1366x{700 + number // 5}", f"10.2.0.{1 + number // 5}"
    if group == "office":
        screen, ip = f"1512x{900 + number % 5}", "10.3.0.1"
    if group == "mobile_network":
        ip = SHARED_ADDRESS
    at = MORNING + timedelta(seconds=rng.uniform(0, 3600))
    result = []

    def add(
        when: datetime, ok: bool, telemetry: Telemetry, history: bool = False, known: bool = True
    ) -> None:
        email = f"{actor}@example.com" if known else f"{actor}@exmaple.com"
        result.append(Attempt(when, group, actor, email, known, ok, ip, CHROME, telemetry, history))

    before = device(rng) if group == "new_phone" else screen
    add(at - timedelta(days=1), True, typed(rng, before), history=True)

    if group == "forgot_password":
        for _ in range(rng.randint(3, 12)):
            add(at, False, typed(rng, screen, ms_to_submit=rng.randint(2000, 9000)))
            at += timedelta(seconds=rng.uniform(6, 60))
        if rng.random() < 0.5:
            add(at, True, typed(rng, screen))
    elif group == "impatient":
        for _ in range(rng.randint(6, 15)):
            add(at, False, enter_again(rng, screen))
            at += timedelta(seconds=rng.uniform(0.12, 0.6))
        add(at + timedelta(seconds=rng.uniform(5, 40)), True, typed(rng, screen))
    else:
        if rng.random() < 0.15:
            add(at, False, typed(rng, screen), known=rng.random() < 0.7)  # typo in password or email
            at += timedelta(seconds=rng.uniform(5, 30))
        add(at, True, filled(rng, screen) if group == "password_manager" else typed(rng, screen))
    return result


def bot(rng: random.Random, group: str, victims: list[str]) -> list[Attempt]:
    """Sixty leaked pairs: most have no account here, three passwords still work."""
    hiding = group == "hiding_bot"
    pairs = [(f"leak-{group}-{i}@example.net", False, False) for i in range(45)]
    pairs += [(email, True, i < 3) for i, email in enumerate(rng.sample(victims, 15))]
    rng.shuffle(pairs)
    at = MORNING + timedelta(seconds=rng.uniform(0, 600))
    result = []
    screen = device(rng)
    for i, (email, known, ok) in enumerate(pairs):
        if hiding and i % 3 == 0:
            screen = f"{1000 + i}x{rng.randint(700, 1400)}"
        telemetry = typed(rng, screen) if hiding else typed(
            rng, screen, webdriver=True, mouse_moves=0, key_presses=0, ms_to_submit=rng.randint(40, 120)
        )
        agent = CHROME if hiding else CHROME.replace("Chrome", "HeadlessChrome")
        ip = SHARED_ADDRESS if hiding else "10.9.0.1"
        result.append(Attempt(at, group, group, email, known, ok, ip, agent, telemetry))
        at += timedelta(seconds=rng.uniform(8, 70) if hiding else 1.0)
    return result


def make_day(seed: int) -> list[Attempt]:
    """All attempts of one day in time order."""
    rng = random.Random(seed)
    attempts = [a for group, n in PEOPLE.items() for i in range(n) for a in person(rng, group, i)]
    victims = sorted({a.email for a in attempts if a.group == "ordinary"})
    for group in BOTS:
        attempts += bot(rng, group, victims)
    return sorted(attempts, key=lambda a: a.at)


def replay(attempts: list[Attempt], db: Path) -> dict[str, Row]:
    """Send every attempt through the policies and count the result by group."""
    store.create(db)
    actions: dict[tuple[str, str], list[tuple[str, bool]]] = defaultdict(list)
    for a in attempts:
        event_id = store.record(
            db, email=a.email, known=a.known, ok=a.ok, ip=a.ip,
            user_agent=a.user_agent, telemetry=a.telemetry, at=a.at,
        )
        result = assess(db, event_id)
        store.save_assessment(db, event_id, result)
        if not a.history:
            actions[a.group, a.actor].append((result.action, a.ok))
    rows = {}
    for group in (*PEOPLE, *BOTS):
        actors = [v for (g, _), v in actions.items() if g == group]
        flat = [x for v in actors for x in v]
        denied = sum(any(action == "deny" for action, _ in v) for v in actors)
        touched = sum(any(action != "allow" for action, _ in v) for v in actors)
        rows[group] = Row(
            actors=len(actors), challenged=touched - denied, denied=denied, attempts=len(flat),
            stopped_attempts=sum(action != "allow" for action, _ in flat),
            logins=sum(action == "allow" and ok for action, ok in flat),
        )
    return rows


def main() -> None:
    """Replay several different days and print the totals."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=20)
    days = parser.parse_args().days
    totals: dict[str, list[int]] = defaultdict(lambda: [0] * len(Row._fields))
    for seed in range(1, days + 1):
        with tempfile.TemporaryDirectory() as folder:
            for group, row in replay(make_day(seed), Path(folder) / "day.db").items():
                totals[group] = [x + y for x, y in zip(totals[group], row, strict=True)]
    print(f"{days} made-up days\n\n{'people':18}{'count':>7}{'challenged':>12}{'denied':>8}{'affected':>10}")
    everyone = [sum(totals[g][i] for g in PEOPLE) for i in range(3)]
    for name, (n, challenged, denied) in [*((g, totals[g][:3]) for g in PEOPLE), ("ALL PEOPLE", everyone)]:
        print(f"{name:18}{n:>7}{challenged:>12}{denied:>8}{(challenged + denied) / n:>10.1%}")
    print(f"\n{'bot':18}{'attempts':>9}{'stopped':>9}{'stolen accounts':>17}")
    for group in BOTS:
        row = Row(*totals[group])
        share = row.stopped_attempts / row.attempts
        print(f"{group:18}{row.attempts:>9}{share:>9.1%}{row.logins:>10} of {3 * days}")


if __name__ == "__main__":
    main()
