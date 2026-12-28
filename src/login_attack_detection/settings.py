"""Every number the detection uses. Starting values, made up for this lab: change and re-test."""

BURST_FAILURES = 10          # failed attempts from one device ...
BURST_SECONDS = 10           # ... within this many seconds

STUFFING_ACCOUNTS = 4        # different accounts from one device ...
STUFFING_SECONDS = 600       # ... within 10 minutes

BRUTE_FORCE_FAILURES = 10    # failed attempts on one account, from any device ...
BRUTE_FORCE_SECONDS = 3600   # ... within 1 hour

LEAKED_LIST_EMAILS = 5       # different emails without an account here, from one address ...
LEAKED_LIST_SECONDS = 3600   # ... within 1 hour

RHYTHM_ATTEMPTS = 6          # this many attempts in a row from one device ...
RHYTHM_SECONDS = 60          # ... within 1 minute ...
RHYTHM_SPREAD_MS = 50        # ... with pauses that differ by no more than this

FAST_SUBMIT_MS = 500         # the form was sent faster than this

# Depends on the client: 101 switches it off, for a site that accepts automation.
BOT_DENY_SCORE = 90          # a bot score that is denied at once
CHALLENGE_AUTOMATED_LOGIN = True  # a working password typed by an automated browser
CHALLENGE_SCORE = 60         # a risk score that is worth an extra check

BOT_POINTS = {
    "automation_browser": 50,
    "headless_browser": 40,
    "many_accounts_per_device": 40,
    "steady_rhythm": 25,
    "burst_failures": 20,
    "no_key_presses": 15,
    "fast_submit": 10,
}
ATO_POINTS = {
    "many_failures_per_account": 60,
    "many_accounts_per_device": 40,
    "new_device": 35,
}
