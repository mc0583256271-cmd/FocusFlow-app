"""Per-client-IP rate limiting for the login and register endpoints (slowapi)."""

from fastapi import Request
from fastapi.responses import JSONResponse
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded

LOGIN_RATE_LIMIT = "10/minute"
REGISTER_RATE_LIMIT = "5/minute;20/hour"


def client_ip(request: Request) -> str:
    """The rate-limit key: the client IP, taken from X-Forwarded-For only when configured."""
    settings = request.app.state.settings
    position = settings.forwarded_client_ip_position
    if position > 0:
        forwarded = [part.strip() for part in request.headers.get("x-forwarded-for", "").split(",")]
        forwarded = [part for part in forwarded if part]
        if len(forwarded) >= position:
            return forwarded[-position]
    return request.client.host if request.client else "unknown"


# In-memory counters: each server instance counts separately (see README, Security).
limiter = Limiter(key_func=client_ip)


async def rate_limit_exceeded_handler(request: Request, exc: RateLimitExceeded) -> JSONResponse:
    retry_after = exc.limit.limit.get_expiry() if exc.limit is not None else 60
    return JSONResponse(
        status_code=429,
        content={"message": "יותר מדי בקשות. נסו שוב בעוד מספר דקות."},
        headers={"Retry-After": str(retry_after)},
    )
