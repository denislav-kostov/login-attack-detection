# Login Attack Detection

A small lab for one question: how do you tell a login attack from ordinary people who mistype their password?

Status: step 1 of 5. The login site records events. There is no bot and no detection rule yet.

1. **Login site that records every attempt** (done)
2. Ordinary users, including an office behind one IP
3. A bot that tries leaked-style credentials against this site
4. Detection rules in SQL, with caught attacks and affected users measured
5. The bot adapts, a rule misses it, the rule is improved

## Run it

```bash
uv run uvicorn --factory login_attack_detection.main:create_app --port 8765
```

Open http://127.0.0.1:8765 and log in as `anna@example.com` with `anna-demo-1`. Then look at the event log:

```bash
sqlite3 -box data/events.db "SELECT id, email, status, device_id, webdriver, mouse_moves, key_presses, ms_to_submit FROM login_events"
```

Tests: `uv run pytest`

## Boundaries

- Everything runs on this computer. The bot will only ever target this site.
- All accounts, passwords and events are made up. Passwords are never recorded.
- The device id is a simple hash of a few browser properties. Two identical computers get the same id.

## How AI was used

The code is written with an AI assistant in small steps. The detection decisions and thresholds are the author's.
