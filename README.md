# Login Attack Detection

A small lab for one question: how do you tell a login attack from ordinary people who mistype their password?

Status: the login site records every attempt and six policies decide about it. The policies have only been tried on test cases and the author's own attempts, not yet on a mix of ordinary users and a bot, so there is no measured detection rate.

1. **Login site that records every attempt** (done)
2. Ordinary users, including an office behind one IP
3. A bot that tries leaked-style credentials against this site
4. Detection policies (first version done), with caught attacks and affected users measured
5. The bot adapts, a rule misses it, the rule is improved

## Run it

```bash
uv run uvicorn --factory login_attack_detection.main:create_app --port 8765
```

Open http://127.0.0.1:8765 and log in as `anna@example.com` with `anna-demo-1`. Then look at the decisions:

```bash
sqlite3 -box data/events.db "SELECT id, email, status, action, policy, bot_score, ato_score FROM event_log"
```

Replay all recorded attempts through the current policies, without changing them:

```bash
uv run python -m login_attack_detection.backtest
```

Tests: `uv run pytest`

## How a decision is made

attempt -> counters (SQL) -> 10 signals -> bot score and account-takeover score -> policies, first match wins

| Policy | How the attempts look | Action |
| --- | --- | --- |
| `burst` | 10 failures from one device in 10 seconds | deny |
| `credential_stuffing` | 4 accounts from one device in 10 minutes and a bot score of 60 or more | deny |
| `obvious_bot` | bot score of 90 or more, already on the first attempt | deny |
| `brute_force` | 10 failures on one account in 1 hour, from any device | challenge |
| `stolen_password` | correct password, but an account-takeover score of 60 or more | challenge |
| `robot_rhythm` | 6 attempts with almost equal pauses and no mouse | challenge |

All numbers are starting values made up for this lab, in `settings.py`. The scores are simple points, not a machine-learning model. `challenge` only shows a message; there is no second factor.

## What did not work

- **"No mouse and a very fast submit means a bot."** The author pressing Enter again on a filled form looks exactly like that. These signals now only add a few points.
- **Policies that only look at repetition.** The first three attempts of an obvious bot were allowed, even with a correct password. `obvious_bot` closes that. It also blocks harmless automation, such as a client's own tests, so `BOT_DENY_SCORE` is a setting each client decides on.
- **Known weakness:** `credential_stuffing` counts one clue twice. It requires many accounts per device, and the same signal already adds 40 points to the bot score it checks. A shared computer with a password manager can reach 65 and be denied.

## Boundaries

- Everything runs on this computer. The bot will only ever target this site.
- All accounts, passwords and events are made up. Passwords are never recorded.
- The device id is a simple hash of a few browser properties. Two identical computers get the same id.

## How AI was used

The code is written with an AI assistant in small steps. The detection decisions and thresholds are the author's.
