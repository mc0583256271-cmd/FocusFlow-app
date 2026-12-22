"""Runtime settings, read from environment variables only (no secrets in code)."""

import os
from collections.abc import Mapping
from dataclasses import dataclass

# Local development origins (Vite dev server and docker compose both serve the client on :3000).
DEV_CORS_ORIGINS = ("http://localhost:3000", "http://127.0.0.1:3000")


def _parse_origins(raw: str) -> tuple[str, ...]:
    origins = tuple(origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip())
    if "*" in origins:
        # A wildcard would let any website call the API from a visitor's browser.
        raise ValueError("CORS_ORIGINS must list explicit origins; '*' is not allowed")
    for origin in origins:
        if not origin.startswith(("https://", "http://")):
            raise ValueError(f"Invalid CORS origin: {origin!r}")
    return origins


@dataclass(frozen=True)
class Settings:
    app_env: str
    cors_origins: tuple[str, ...]
    # Position of the client IP in X-Forwarded-For, counted from the right (1 = last entry).
    # 0 ignores the header and uses the connection's address. Only set it behind a proxy that
    # appends the client IP, otherwise clients could choose their own rate-limit key.
    forwarded_client_ip_position: int

    @property
    def is_production(self) -> bool:
        return self.app_env == "production"

    @classmethod
    def from_env(cls, env: Mapping[str, str] = os.environ) -> "Settings":
        app_env = env.get("APP_ENV", "development").strip().lower() or "development"
        raw_origins = env.get("CORS_ORIGINS")
        if raw_origins is None:
            # In production the client is served from the same origin as the API: no CORS needed.
            origins = () if app_env == "production" else DEV_CORS_ORIGINS
        else:
            origins = _parse_origins(raw_origins)
        position = int(env.get("FORWARDED_CLIENT_IP_POSITION", "0") or 0)
        if position < 0:
            raise ValueError("FORWARDED_CLIENT_IP_POSITION must be 0 or a positive number")
        return cls(app_env=app_env, cors_origins=origins, forwarded_client_ip_position=position)


settings = Settings.from_env()
