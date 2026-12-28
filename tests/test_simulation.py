"""The made-up people and attacks, and how the result is counted."""

from collections import Counter
from pathlib import Path

import pytest

from login_attack_detection import simulation as sim


@pytest.fixture(scope="module")
def attempts() -> list[sim.Attempt]:
    return sim.make_day(seed=1)


def test_same_seed_gives_the_same_day(attempts):
    assert sim.make_day(seed=1) == attempts
    assert sim.make_day(seed=2) != attempts


def test_there_are_200_ordinary_people_in_every_group(attempts):
    people = {(a.group, a.actor) for a in attempts if a.group in sim.PEOPLE}
    assert Counter(group for group, _ in people) == sim.PEOPLE
    assert sum(sim.PEOPLE.values()) == 200


def test_attempts_are_in_time_order(attempts):
    assert [a.at for a in attempts] == sorted(a.at for a in attempts)


def test_people_only_use_their_own_account(attempts):
    for actor in {a.actor for a in attempts if a.group in sim.PEOPLE}:
        emails = {a.email for a in attempts if a.actor == actor}
        assert emails <= {f"{actor}@example.com", f"{actor}@exmaple.com"}


def test_office_shares_one_address_and_a_few_laptop_models(attempts):
    office = [a for a in attempts if a.group == "office" and not a.history]
    assert len({a.ip for a in office}) == 1
    assert len({a.telemetry.screen for a in office}) < sim.PEOPLE["office"]


def test_hiding_bot_leaves_no_automation_flag_and_changes_device(attempts):
    bot = [a for a in attempts if a.group == "hiding_bot"]
    assert not any(a.telemetry.webdriver or "Headless" in a.user_agent for a in bot)
    assert len({a.ip for a in bot}) == 1
    per_device = Counter(a.telemetry.screen for a in bot)
    assert max(per_device.values()) == 3


def test_both_bots_have_some_working_passwords(attempts):
    for group in sim.BOTS:
        assert 0 < sum(a.ok for a in attempts if a.group == group) < 5


def test_result_counts_people_not_attempts(tmp_path: Path, attempts):
    result = sim.replay(attempts, tmp_path / "day.db")
    assert sum(result[g].actors for g in sim.PEOPLE) == 200
    for row in result.values():
        assert row.denied + row.challenged <= row.actors


def test_simple_bot_steals_nothing(tmp_path: Path, attempts):
    result = sim.replay(attempts, tmp_path / "day.db")
    assert result["simple_bot"].stopped_attempts == result["simple_bot"].attempts
    assert result["simple_bot"].logins == 0


def test_some_people_share_the_address_of_the_hiding_bot(attempts):
    address = {g: {a.ip for a in attempts if a.group == g and not a.history} for g in ("mobile_network", "hiding_bot")}
    assert address["mobile_network"] == address["hiding_bot"]


def test_hiding_bot_loses_most_accounts(tmp_path: Path):
    stolen = [sim.replay(sim.make_day(seed), tmp_path / f"{seed}.db")["hiding_bot"].logins for seed in (1, 2, 3)]
    assert sum(stolen) < 3
