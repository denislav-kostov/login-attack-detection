"""The bot attacks only this computer, and the site stops it."""

import inspect
import threading
import time
from pathlib import Path

import pytest
import uvicorn
from playwright.sync_api import sync_playwright

from login_attack_detection import bot
from login_attack_detection.main import create_app


def test_the_target_cannot_be_changed_to_another_computer():
    assert bot.site(8765) == "http://127.0.0.1:8765"
    assert list(inspect.signature(bot.attack).parameters) == ["port", "pause"]
    with pytest.raises(ValueError):
        bot.site("8765@example.com")  # type: ignore[arg-type]


def test_every_attempt_of_the_bot_is_denied(tmp_path: Path):
    with sync_playwright() as p:
        if not Path(p.chromium.executable_path).exists():
            pytest.skip("Chromium is not installed: uv run playwright install chromium")
    server = uvicorn.Server(uvicorn.Config(create_app(tmp_path / "e.db"), port=8798, log_level="error"))
    thread = threading.Thread(target=server.run)
    thread.start()
    try:
        while not server.started:
            time.sleep(0.05)
        answers = bot.attack(port=8798, pause=0)
    finally:
        server.should_exit = True
        thread.join()
    assert len(answers) == len(bot.LEAKED)
    assert {status for _, status in answers} == {403}
