"""The bot attacks only this computer, and the site stops it."""

import inspect
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

import pytest
import uvicorn
from playwright.sync_api import sync_playwright

from login_attack_detection import bot
from login_attack_detection.main import create_app


def test_the_target_cannot_be_changed_to_another_computer():
    assert bot.site(8765) == "http://127.0.0.1:8765"
    assert list(inspect.signature(bot.attack).parameters) == ["port", "pause", "smart"]
    with pytest.raises(ValueError):
        bot.site("8765@example.com")  # type: ignore[arg-type]


@contextmanager
def running_site(db: Path, port: int) -> Iterator[None]:
    """The real site on a spare port, only while the test needs it."""
    with sync_playwright() as p:
        if not Path(p.chromium.executable_path).exists():
            pytest.skip("Chromium is not installed: uv run playwright install chromium")
    server = uvicorn.Server(uvicorn.Config(create_app(db), port=port, log_level="error"))
    thread = threading.Thread(target=server.run)
    thread.start()
    try:
        while not server.started:
            time.sleep(0.05)
        yield
    finally:
        server.should_exit = True
        thread.join()


def test_every_attempt_of_the_simple_bot_is_stopped(tmp_path: Path):
    with running_site(tmp_path / "e.db", 8798):
        answers = bot.attack(port=8798, pause=0)
    assert len(answers) == len(bot.LEAKED)
    assert {status for _, status in answers} == {403}


def test_smart_bot_acts_like_people_until_its_list_gives_it_away(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(bot, "TYPING_MS", (12, 20))
    db = tmp_path / "e.db"
    with running_site(db, 8797):
        answers = bot.attack(port=8797, pause=0.05, smart=True)
    with closing(sqlite3.connect(db)) as con:
        rows = con.execute("SELECT device_id, email, key_presses, mouse_moves, user_agent FROM login_events").fetchall()
    devices = {row[0] for row in rows}
    assert len(devices) >= 4
    assert max(sum(row[0] == d for row in rows) for d in devices) <= 3
    assert all(keys > 10 and moves > 0 and "Headless" not in agent for _, _, keys, moves, agent in rows)
    assert answers[0][1] in (200, 401)  # one attempt is not enough to know
    assert answers[-1][1] == 403
