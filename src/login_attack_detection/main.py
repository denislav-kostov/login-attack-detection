"""The login site. It runs only on this computer and has only made-up accounts."""

import hmac
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse

from login_attack_detection import store
from login_attack_detection.models import LoginAttempt
from login_attack_detection.policies import assess

PAGE = Path(__file__).parent / "static" / "login.html"
NAMES = ("anna", "boris", "vera", "georgi", "diana", "emil")
ACCOUNTS = {f"{name}@example.com": f"{name}-demo-1" for name in NAMES}


def create_app(db: Path = Path("data/events.db")) -> FastAPI:
    """Build the site around one event database."""
    store.create(db)
    app = FastAPI(title="Login attack detection lab")

    @app.get("/")
    def page() -> FileResponse:
        """Show the login form."""
        return FileResponse(PAGE)

    @app.post("/login")
    def login(attempt: LoginAttempt, request: Request) -> JSONResponse:
        """Check the password, record the attempt, apply the policies and answer."""
        expected = ACCOUNTS.get(attempt.email)
        given = attempt.password.get_secret_value()
        ok = expected is not None and hmac.compare_digest(given.encode(), expected.encode())
        event_id = store.record(
            db,
            email=attempt.email,
            known=expected is not None,
            ok=ok,
            ip=request.client.host if request.client else "unknown",
            user_agent=request.headers.get("user-agent", ""),
            telemetry=attempt.telemetry,
        )
        result = assess(db, event_id)
        store.save_assessment(db, event_id, result)
        if result.action != "allow":
            return JSONResponse({"ok": False, "action": result.action}, status_code=403)
        return JSONResponse({"ok": ok}, status_code=200 if ok else 401)

    return app
