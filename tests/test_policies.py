"""How an attempt is made decides which policy matches it."""

from datetime import datetime, timedelta
from pathlib import Path

import pytest

from login_attack_detection import store
from login_attack_detection.models import Telemetry
from login_attack_detection.policies import Assessment, assess

START = datetime(2026, 12, 28, 9, 0, 0)
HUMAN = {"webdriver": False, "mouse_moves": 40, "key_presses": 25, "ms_to_submit": 6200}
ENTER = {"webdriver": False, "mouse_moves": 0, "key_presses": 1, "ms_to_submit": 130}
BOT = {"webdriver": True, "mouse_moves": 0, "key_presses": 0, "ms_to_submit": 80}


class Lab:
    """Replays attempts at chosen moments."""

    def __init__(self, db: Path) -> None:
        self.db = db
        store.create(db)

    def attempt(
        self, second: float, email: str = "anna@example.com", *, ok: bool = False,
        known: bool = True, behaviour: dict = HUMAN, screen: str = "1512x982", agent: str = "Chrome",
        ip: str = "10.0.0.1",
    ) -> Assessment:
        """Record one attempt and return what the policies say about it."""
        telemetry = Telemetry(platform="Mac", timezone="Europe/Sofia", screen=screen, **behaviour)
        event_id = store.record(
            self.db, email=email, known=known, ok=ok, ip=ip, user_agent=agent,
            telemetry=telemetry, at=START + timedelta(seconds=second),
        )
        result = assess(self.db, event_id)
        store.save_assessment(self.db, event_id, result)
        return result


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path / "events.db")


def test_ordinary_login_is_allowed(lab):
    result = lab.attempt(0, ok=True)
    assert (result.action, result.policy, result.bot, result.ato) == ("allow", "default", 0, 0)


def test_a_few_typos_are_allowed(lab):
    assert [lab.attempt(i * 8).action for i in range(4)] == ["allow"] * 4


def test_burst_is_denied_from_the_tenth_failure(lab):
    results = [lab.attempt(i * 0.7 + (i % 3) * 0.1, behaviour=ENTER) for i in range(10)]
    assert "deny" not in [r.action for r in results[:9]]
    assert (results[9].action, results[9].policy) == ("deny", "burst")


def test_burst_window_forgets_old_failures(lab):
    for i in range(9):
        lab.attempt(i * 0.5)
    assert lab.attempt(60).policy != "burst"


def test_bot_trying_many_accounts_is_denied(lab):
    results = [lab.attempt(i * 15, f"user{i}@example.com", known=False, behaviour=BOT) for i in range(4)]
    assert results[2].policy != "credential_stuffing"
    assert (results[3].action, results[3].policy) == ("deny", "credential_stuffing")


def test_family_computer_with_four_accounts_is_allowed(lab):
    results = [lab.attempt(i * 90, f"user{i}@example.com", ok=True) for i in range(4)]
    assert "many_accounts_per_device" in results[3].signals
    assert results[3].action == "allow"


def test_brute_force_is_challenged_even_when_devices_change(lab):
    results = [lab.attempt(i * 60 + i * i, screen=f"{i}x{i}") for i in range(10)]
    assert (results[9].action, results[9].policy) == ("challenge", "brute_force")


def test_correct_password_from_new_device_that_tried_others_is_challenged(lab):
    lab.attempt(0, ok=True)
    for i in range(3):
        lab.attempt(100 + i * 40 + i * i, f"user{i}@example.com", known=False, screen="800x600")
    result = lab.attempt(400, ok=True, screen="800x600")
    assert (result.action, result.policy) == ("challenge", "stolen_password")


def test_new_phone_alone_is_allowed(lab):
    lab.attempt(0, ok=True)
    result = lab.attempt(100, ok=True, screen="390x844")
    assert "new_device" in result.signals
    assert result.action == "allow"


def test_first_device_of_an_account_is_not_new(lab):
    assert "new_device" not in lab.attempt(0, ok=True).signals


def test_clockwork_attempts_have_a_rhythm(lab):
    results = [lab.attempt(i * 5, behaviour=ENTER) for i in range(6)]
    assert "steady_rhythm" not in results[4].signals
    assert "steady_rhythm" in results[5].signals


def test_uneven_attempts_have_no_rhythm(lab):
    results = [lab.attempt(s, behaviour=ENTER) for s in (0, 4, 11, 13, 22, 29)]
    assert "steady_rhythm" not in results[5].signals


def test_scores_never_exceed_100(lab):
    for i in range(4):
        result = lab.attempt(i * 15, f"u{i}@example.com", behaviour=BOT, agent="HeadlessChrome")
    assert result.bot == 100


def test_obvious_bot_is_denied_on_its_first_attempt_even_with_the_right_password(lab):
    result = lab.attempt(0, ok=True, behaviour=BOT, agent="HeadlessChrome")
    assert (result.action, result.policy) == ("deny", "obvious_bot")


def test_client_can_tolerate_obvious_bots(lab, monkeypatch):
    monkeypatch.setattr("login_attack_detection.settings.BOT_DENY_SCORE", 101)
    monkeypatch.setattr("login_attack_detection.settings.CHALLENGE_AUTOMATED_LOGIN", False)
    assert lab.attempt(0, ok=True, behaviour=BOT, agent="HeadlessChrome").action == "allow"


def test_password_manager_is_not_an_obvious_bot(lab):
    filled = {"webdriver": False, "mouse_moves": 0, "key_presses": 0, "ms_to_submit": 300}
    assert lab.attempt(0, ok=True, behaviour=filled).action == "allow"


def test_shared_computer_with_a_password_manager_is_allowed(lab):
    filled = {"webdriver": False, "mouse_moves": 0, "key_presses": 0, "ms_to_submit": 300}
    results = [lab.attempt(i * i * 20, f"user{i}@example.com", ok=True, behaviour=filled) for i in range(4)]
    assert "many_accounts_per_device" in results[3].signals
    assert results[3].bot >= 60
    assert results[3].action == "allow"


def leaked(lab, number: int, ip: str = "10.0.0.1"):
    """A leaked pair without an account here, each from a new device."""
    return lab.attempt(number * 60 + number**2, f"x{number}@example.net", known=False,
                       screen=f"{number}x{number}", ip=ip)


def test_changing_devices_does_not_hide_a_leaked_list(lab):
    results = [leaked(lab, i) for i in range(5)]
    assert [r.action for r in results[:4]] == ["allow"] * 4
    assert (results[4].action, results[4].policy) == ("challenge", "leaked_list")


def test_working_password_from_a_leaked_list_is_challenged(lab):
    for i in range(5):
        leaked(lab, i)
    result = lab.attempt(500, ok=True, screen="9x9")
    assert (result.action, result.policy) == ("challenge", "leaked_list")


def test_leaked_list_from_another_address_does_not_matter(lab):
    for i in range(5):
        leaked(lab, i, ip="10.0.0.2")
    assert lab.attempt(500, ok=True).action == "allow"


def test_office_where_everyone_has_an_account_is_allowed(lab):
    results = [lab.attempt(i * 30 + i * i, f"o{i}@example.com", ok=i % 4 > 0, screen=f"{i}x1") for i in range(30)]
    assert {r.action for r in results} == {"allow"}


def test_there_are_six_policies_and_ten_signals(lab):
    from login_attack_detection.policies import POLICIES, SIGNALS
    assert (len(POLICIES), len(SIGNALS)) == (6, 10)


def test_neighbour_on_their_usual_device_is_not_disturbed(lab):
    lab.attempt(-86400, ok=True)
    for i in range(5):
        leaked(lab, i)
    assert lab.attempt(500, ok=True).action == "allow"


def test_automated_browser_with_a_working_password_is_challenged_at_once(lab):
    careful = HUMAN | {"webdriver": True}
    result = lab.attempt(0, ok=True, behaviour=careful)
    assert (result.action, result.policy) == ("challenge", "stolen_password")


def test_automated_browser_with_a_wrong_password_waits_for_other_policies(lab):
    assert lab.attempt(0, behaviour=HUMAN | {"webdriver": True}).action == "allow"
