# Login Attack Detection

A small lab for one question: how do you tell a login attack from ordinary people who mistype their password?

The same bot, the same six leaked passwords, one of which still works:

| Account | Password | Without policies | With policies |
| --- | --- | --- | --- |
| anna, ivan, boris, maria, emil | wrong | wrong password | stopped |
| **diana** | **correct** | **LOGGED IN** | **stopped** |

This is one simple bot that does not hide. A bot that does is step 5.

Status: the login site records every attempt and six policies decide about it. The policies have only been tried on test cases, one simple bot and the author's own attempts, not yet on a mix of ordinary users and attackers, so there is no measured detection rate.

1. **Login site that records every attempt** (done)
2. Ordinary users, including an office behind one IP
3. A bot that tries leaked-style credentials against this site (first version done)
4. Detection policies (first version done); caught attacks and affected users are still to be measured
5. The bot adapts, a rule misses it, the rule is improved

## Run it

Needs [uv](https://docs.astral.sh/uv/) and the `sqlite3` command.

```bash
uv run uvicorn --factory login_attack_detection.main:create_app --port 8765
```

Open http://127.0.0.1:8765 and log in as `anna@example.com` with `anna-demo-1`. Then look at the decisions:

```bash
sqlite3 -box data/events.db "SELECT id, email, status, action, policy, bot_score, ato_score FROM event_log"
```

Let the bot attack the running site (once: `uv run playwright install chromium`):

```bash
uv run python -m login_attack_detection.bot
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
| `credential_stuffing` | 4 accounts from one device in 10 minutes and a sign of automation (automated or headless browser, steady rhythm) | deny |
| `obvious_bot` | bot score of 90 or more, already on the first attempt | deny |
| `brute_force` | 10 failures on one account in 1 hour, from any device | challenge |
| `stolen_password` | correct password, but an account-takeover score of 60 or more | challenge |
| `robot_rhythm` | 6 attempts with almost equal pauses and no mouse | challenge |

All numbers are starting values made up for this lab, in `settings.py`. The scores are simple points, not a machine-learning model. `challenge` only shows a message; there is no second factor.

## What did not work

- **"No mouse and a very fast submit means a bot."** The author pressing Enter again on a filled form looks exactly like that. These signals now only add a few points.
- **Policies that only looked at repetition.** The first three attempts of an obvious bot were allowed, even with a correct password. `obvious_bot` closes that. It also blocks harmless automation, such as a client's own tests, so `BOT_DENY_SCORE` is a setting each client decides on.
- **Counting one clue twice.** `credential_stuffing` first required many accounts per device and a bot score of 60, but that same signal already gave 40 of the points. A shared computer with a password manager would have reached 65 and been denied. The policy now asks for a separate sign of automation.

## Boundaries

- Everything runs on this computer. The bot's address is fixed to 127.0.0.1.
- All accounts, passwords and events are made up. Passwords are never recorded.
- The device id is a simple hash of a few browser properties. Two identical computers get the same id.

## How AI was used

The code is written with an AI assistant in small steps. The author reviews the results and decides how the policies should behave. The point values and most thresholds are the assistant's starting proposals, to be tuned on data.
