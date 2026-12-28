# Login Attack Detection

A small lab for one question: how do you tell a login attack from ordinary people who mistype their password?

The same bot, the same six leaked passwords, one of which still works:

| Account | Password | Without policies | With policies |
| --- | --- | --- | --- |
| anna, ivan, boris, maria, emil | wrong | wrong password | stopped |
| **diana** | **correct** | **LOGGED IN** | **stopped** |

This is the simple bot. A smarter one changes its device every three accounts, moves the mouse and types like a person. In two live runs it reached Diana in the same situation, with four emails tried that have no account here, one short of what the `leaked_list` policy needs:

| Smart bot, live | Unknown emails before Diana | Diana, correct password |
| --- | --- | --- |
| Before the last fix | 4 | **LOGGED IN** |
| After it | 4 | **stopped** by `stolen_password` |

The fix does not count anything: a correct password typed by an automated browser is challenged at once.

Status: a learning project. Everything runs on one computer with made-up accounts and people.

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
uv run python -m login_attack_detection.bot          # simple, about 10 seconds
uv run python -m login_attack_detection.bot --smart  # changes devices, types like a person, about a minute
```

Everything here comes from one address, so an attack also affects your own next logins for an hour. To start clean, stop the site, rename `data/events.db` and start it again.

Replay all recorded attempts through the current policies, without changing them:

```bash
uv run python -m login_attack_detection.backtest
```

Tests: `uv run pytest`

## How a decision is made

attempt -> counters (SQL) -> 10 signals -> bot score and account-takeover score -> policies, first match wins

| Policy | How the attempts look | Action | Why this action |
| --- | --- | --- | --- |
| `burst` | 10 failures from one device in 10 seconds | deny | counts one device and forgets after 10 seconds, so it hits only who is doing it |
| `credential_stuffing` | 4 accounts from one device in 10 minutes and a sign of automation | deny | a family computer has the accounts but not the automation |
| `obvious_bot` | bot score of 90 or more, already on the first attempt | deny | several clear signs at once; a client that welcomes automation can switch it off |
| `leaked_list` | 5 different emails without an account here, from one address in 1 hour, unless the device is known for the account | challenge | an address can be shared, so innocent neighbours must be able to continue |
| `brute_force` | 10 failures on one account in 1 hour, from any device | challenge | deny would also keep the real owner out |
| `stolen_password` | correct password, but an account-takeover score of 60 or more or an automated browser | challenge | it may be the owner on a new device or with a tool they trust |

The rule behind the actions: **deny when only the attacker is hit, challenge when an innocent person could be.**

All numbers are starting values made up for this lab, in `settings.py`. The scores are simple points, not a machine-learning model. `challenge` only shows a message; there is no second factor.

## Measurement

20 made-up days, each with 200 people and two bots that try 60 leaked pairs, three of which still work:

| Bot | Attempts stopped | Accounts stolen |
| --- | --- | --- |
| Simple: one device, headless | 100% | 0 of 60 |
| Hiding: new device every 3 accounts, human-like typing, uneven pauses | 91% | 5 of 60 (60 of 60 before `leaked_list`) |

| People | Affected | Why |
| --- | --- | --- |
| Ordinary, password manager, family computer, office behind one address, new phone | 0 of 2,900 | |
| Same mobile address as the hiding bot | 25 of 600 challenged | all of them mistyped their own email |
| Forgotten password | 120 of 400 challenged | 10 failures in an hour looks like brute force |
| Pressing Enter again and again | 61 of 100 denied | 10 failures in 10 seconds is a burst |
| **All** | **206 of 4,000 (about 5%)** | |

The five stolen accounts were tried before the bot had used five unknown emails. The hiding bot in this table is simulated events; `bot --smart` is a real browser that does not hide its automation flag.

The people and bots are assumptions, not real traffic, so 5% says how the policies treat this mix and nothing about a real site. Reproduce it with:

```bash
uv run python -m login_attack_detection.simulation
```

## What did not work

- **"No mouse and a very fast submit means a bot."** The author pressing Enter again on a filled form looks exactly like that. A fast submit now adds only a few points and a missing mouse none.
- **Policies that only looked at repetition.** The first three attempts of an obvious bot were allowed, even with a correct password. `obvious_bot` closes that. It also blocks harmless automation, such as a client's own tests, so `BOT_DENY_SCORE` is a setting each client decides on.
- **Counting only by device and account.** A bot that changed its device every three accounts stayed under every limit and got into all 60 accounts. What it could not change was its list: most of the emails had no account here.
- **Counting only by address.** The first version of `leaked_list` stopped that bot but also challenged 87% of the innocent people behind the same mobile address. Letting through devices already known for the account brought that down to 4%.
- **Waiting for a counter.** In a live run the smart bot logged in as Diana on its seventh attempt; `leaked_list` started on the eighth. A counter always lets the first attempts through. `stolen_password` now also looks at the attempt itself: a working password in an automated browser is challenged at once. A bot that hides that flag still has those first attempts.
- **Counting one clue twice.** `credential_stuffing` first required many accounts per device and a bot score of 60, but that same signal already gave 40 of the points. A shared computer with a password manager would have reached 65 and been denied. The policy now asks for a separate sign of automation.

## Boundaries

- Everything runs on this computer. The bot's address is fixed to 127.0.0.1.
- All accounts, passwords and events are made up. Passwords are never recorded.
- The device id is a simple hash of a few browser properties. Two identical computers get the same id.

## How AI was used

The code is written with an AI assistant in small steps. The author reviews the results and decides how the policies should behave. The point values and most thresholds are the assistant's starting proposals, to be tuned on data.
