import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError
from slowapi.errors import RateLimitExceeded

from database import db
from rate_limit import limiter, rate_limit_exceeded_handler
from routers.authRouters import router as auth_router
from routers.contentRouters import router as content_router
from routers.sessionRouters import router as session_router
from settings import Settings, settings as default_settings

logger = logging.getLogger("focusflow")

# The API only returns JSON, so its responses may not load or embed anything.
API_SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
# Swagger UI (development only) loads scripts and styles from a CDN, so it keeps no CSP.
DOCS_PATHS = ("/docs", "/redoc", "/openapi.json")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    try:
        # Unique email in the database itself, not only a check in code (two simultaneous sign-ups).
        await db.users.create_index("email", unique=True)
        # Revoked tokens disappear once they would have expired anyway.
        await db.revoked_tokens.create_index("expires_at", expireAfterSeconds=0)
        # Failed-login counters disappear when their window ends.
        await db.login_failures.create_index("expires_at", expireAfterSeconds=0)
    except PyMongoError as error:
        logger.warning("Could not create indexes: %s", error)
    yield


async def http_exception_handler(request: Request, exc: HTTPException):
    detail = exc.detail
    if isinstance(detail, dict):
        message = detail.get("message") or detail.get("detail") or "Request failed"
    elif isinstance(detail, list):
        message = detail[0].get("msg") if detail and isinstance(detail[0], dict) else "Request failed"
    else:
        message = str(detail)
    return JSONResponse(status_code=exc.status_code, content={"message": message}, headers=exc.headers)


async def validation_exception_handler(request: Request, exc: RequestValidationError):
    message = exc.errors()[0].get("msg") if exc.errors() else "Invalid request data"
    # Pydantic prefixes messages raised from validators with "Value error, ".
    message = message.removeprefix("Value error, ")
    return JSONResponse(status_code=422, content={"message": message})


async def unhandled_exception_handler(request: Request, exc: Exception):
    # The details go to the server log only; clients never see stack traces or internal errors.
    logger.exception("Unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(status_code=500, content={"message": "Internal server error"})


def create_app(settings: Settings = default_settings) -> FastAPI:
    # כאן מחברים הגדרות כלליות ונתיבים לאפליקציית FastAPI.
    docs_enabled = not settings.is_production
    app = FastAPI(
        title="FocusFlow Backend",
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    app.state.settings = settings
    app.state.limiter = limiter

    # Only the configured origins (none in production: the client is served from the same origin).
    # Tokens are sent in the Authorization header, not cookies, so credentials are not allowed.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        for name, value in API_SECURITY_HEADERS.items():
            if name == "Content-Security-Policy" and request.url.path.startswith(DOCS_PATHS):
                continue
            response.headers.setdefault(name, value)
        if request.url.path.startswith("/api/"):
            # Responses may contain tokens or personal data: never store them in caches.
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    # חיבור הנתבים לאפליקציה הראשית
    app.include_router(auth_router)
    app.include_router(content_router)
    app.include_router(session_router)

    app.add_exception_handler(HTTPException, http_exception_handler)
    app.add_exception_handler(RequestValidationError, validation_exception_handler)
    app.add_exception_handler(RateLimitExceeded, rate_limit_exceeded_handler)
    app.add_exception_handler(Exception, unhandled_exception_handler)

    @app.get("/health")
    def health_check():
        return {"status": "ok"}

    return app


app = create_app()
