"""What the login page is allowed to send."""

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, SecretStr, StringConstraints

ShortText = Annotated[str, StringConstraints(max_length=100)]
Email = Annotated[
    str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=3, max_length=254)
]


class Telemetry(BaseModel):
    """Device and behaviour data collected in the browser."""

    model_config = ConfigDict(strict=True, extra="forbid")

    platform: ShortText
    timezone: ShortText
    screen: ShortText
    webdriver: bool
    mouse_moves: int = Field(ge=0)
    key_presses: int = Field(ge=0)
    ms_to_submit: int = Field(ge=0)


class LoginAttempt(BaseModel):
    """One submitted login form."""

    model_config = ConfigDict(strict=True, extra="forbid")

    email: Email
    password: SecretStr = Field(max_length=200)
    telemetry: Telemetry
