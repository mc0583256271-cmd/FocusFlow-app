<div align="center">

# 🎯 FocusFlow

**Know when your focus slips, while you read or watch.**

FocusFlow uses your webcam to measure concentration in real time, entirely in the browser,<br>
and steps in when your attention drifts: a gentle chime, a lower volume, or a paused video.

[![Live demo](https://img.shields.io/badge/▶_Live_demo-focusflow--app.ddns.net-2ea44f?style=for-the-badge)](https://focusflow-app.ddns.net)

[![CI](https://github.com/mc0583256271-cmd/FocusFlow-app/actions/workflows/ci.yml/badge.svg)](https://github.com/mc0583256271-cmd/FocusFlow-app/actions/workflows/ci.yml)
[![Security](https://github.com/mc0583256271-cmd/FocusFlow-app/actions/workflows/security.yml/badge.svg)](https://github.com/mc0583256271-cmd/FocusFlow-app/actions/workflows/security.yml)

![React](https://img.shields.io/badge/React_18-20232A?logo=react&logoColor=61DAFB)
![Vite](https://img.shields.io/badge/Vite-646CFF?logo=vite&logoColor=white)
![MediaPipe](https://img.shields.io/badge/MediaPipe-0097A7?logo=google&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?logo=fastapi&logoColor=white)
![MongoDB](https://img.shields.io/badge/MongoDB_Atlas-47A248?logo=mongodb&logoColor=white)
![Google Cloud](https://img.shields.io/badge/Cloud_Run-4285F4?logo=googlecloud&logoColor=white)
![Tests](https://img.shields.io/badge/tests-77_frontend_·_65_backend-brightgreen)

</div>

---

## ✨ Features

| | |
| --- | --- |
| 📚 **Personal library** | Save articles, YouTube videos or plain text to study later. |
| 🎥 **Real-time concentration score** | A face-landmark model reads head pose, gaze, eye openness, blinks, yawns, talking and head stillness, and updates a score every second. |
| 🔔 **Smart interventions** | Attention dips → the video lowers its volume and chimes. Stays low, or you switch tabs → the video pauses until you're back. |
| 🖼️ **Anti-cheat** | A face that never blinks is probably a photo. The video pauses. |
| 📈 **Session history** | Every session is saved with its average score, duration and concentration charts. |
| 🔒 **Private by design** | The camera stream never leaves the browser. Only the numeric score is sent to the server. |

## 🧠 How the score works

```
concentration = visual attention × engagement × talking factor
```

- **Visual attention:** is the head facing the screen, is the gaze on it, are the eyes open, is the face in frame.
- **Engagement:** natural gaze movement (not a frozen stare), a healthy blink rate, no yawning, a calm head.
- **Talking factor:** sustained talking lowers the score. A short word or a laugh doesn't count.

For videos, the score is only measured while the video is playing.

| Condition | Action |
| --- | --- |
| Score below 50% for 5 s | Lower the volume and play a chime |
| Score below 25% for 15 s | Pause the video |
| Tab or window left for 5 s | Pause the video |
| Score back above 60% | Restore the volume |

## 🏗️ Architecture

```mermaid
flowchart TB
    U["🧑 Browser<br/>(MediaPipe runs here)"] -->|HTTPS| LB["Google Cloud Load Balancer<br/>managed TLS certificate"]
    DNS["focusflow-app.ddns.net"] -.->|A record| LB
    LB -->|"/api/*, /health"| BE["Cloud Run · backend<br/>FastAPI :8000"]
    LB -->|everything else| FE["Cloud Run · frontend<br/>nginx + React :3000"]
    BE --> DB[("MongoDB Atlas")]
    SM["🔐 Secret Manager"] -.->|"MONGO_URI, JWT_SECRET_KEY"| BE
```

- **One domain for everything.** The load balancer routes by path, so the client calls `/api` on the same origin. No CORS.
- **Stateless, horizontally scalable backend.** All state, including failed-login counters, lives in MongoDB, so any number of Cloud Run instances share the same view.
- **Locked-down services.** Cloud Run only accepts traffic from the load balancer, so the direct `run.app` URLs are closed.
- **No secrets in code or images.** They are injected from Secret Manager at runtime.

## 🛡️ Security

Report vulnerabilities privately – see [SECURITY.md](SECURITY.md).

### Threat model

| Threat | Protection in this repository |
| --- | --- |
| Stolen or guessed passwords | **bcrypt** hashes; strength rules enforced server-side; **5 failed logins lock the email for 15 minutes**, shared across instances (MongoDB); a missing email takes as long to reject as a wrong password (no account enumeration) |
| Automated login/sign-up abuse | Per-IP **rate limits** (slowapi): login 10/minute, register 5/minute and 20/hour; `429` with `Retry-After` |
| Forged or stolen tokens | **JWT HS256**, algorithm pinned on decode, `sub`/`exp`/`iat`/`jti` required, 1-hour expiry; logout revokes the token (`jti` blacklist); a password change or account deletion invalidates every older token. With `APP_ENV=production` the server refuses to start without a `JWT_SECRET_KEY` of at least 32 characters |
| Cross-site requests | **CORS** allows only origins from `CORS_ORIGINS` (none by default in production, where the client is same-origin; `*` is refused); no credentialed CORS |
| XSS, clickjacking, MIME sniffing | nginx sends a strict **Content-Security-Policy** (scripts only from the site and the YouTube IFrame API, only YouTube may be embedded, `frame-ancestors 'none'`), **HSTS**, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy` (camera only for the site). The API sends the same headers with `default-src 'none'` and `Cache-Control: no-store`. Saved links must be `http(s)` |
| NoSQL operator injection | Every request body is a typed Pydantic model, so `{"$ne": ...}` objects are rejected (`422`); ids are parsed as `ObjectId`; every query is scoped to the logged-in user |
| Information leaks | Unhandled errors return a generic `500` without stack traces; API docs are off in production |
| Leaked secrets | Secrets only from environment variables (Secret Manager in the cloud); `.env` files are git-ignored and excluded from images; Gitleaks in CI and pre-commit |
| Vulnerable dependencies and images | pip-audit, npm audit, Trivy and Dependabot (see below); pinned Python dependencies and npm lock file |
| Container compromise | Both images run as **non-root**, from slim/alpine bases pinned by digest, multi-stage builds, no pip in the backend runtime, OS packages upgraded at build, `HEALTHCHECK` |

### Automated checks

| Check | When | Fails the build when |
| --- | --- | --- |
| CodeQL (Python, JavaScript, GitHub Actions) | [`security.yml`](.github/workflows/security.yml): push to `main`, every PR, weekly, manual | never – results go to the Security tab |
| Bandit (backend, SARIF uploaded) | same | a finding of medium severity **and** medium confidence or higher |
| pip-audit (`backend/requirements.txt`) | same | a vulnerability has a fixed version |
| npm audit (`--omit=dev`) | same | a high or critical vulnerability in a runtime dependency |
| Trivy image scan, backend and frontend (fixable findings uploaded as SARIF; the full list, unfixed included, is in the job log) | same, and in [`ci.yml`](.github/workflows/ci.yml) **before** images are pushed to GHCR | a CRITICAL/HIGH vulnerability with a fix available |
| Trivy config (Dockerfiles, compose) | `security.yml` | a HIGH/CRITICAL misconfiguration |
| Gitleaks (full git history) | `security.yml`, pre-commit | any finding |
| Backend security tests (pytest) | `ci.yml`, every push and PR | any failing test |

### Limitations

* **Rate limits are per server instance.** slowapi keeps its counters in memory, so with several
  Cloud Run instances a client can get the limit once per instance. The 15-minute lockout per email
  is stored in MongoDB and is shared.
* **Behind a proxy, set `FORWARDED_CLIENT_IP_POSITION`.** Without it the backend sees the proxy's
  address, and every user shares one rate-limit counter. It is off by default because a wrong value
  would let clients choose their own key. docker compose sets it to `1` (nginx). Behind the Google
  Cloud load balancer the right value depends on the setup and has to be checked against the real
  `X-Forwarded-For` header.
* **Tokens are kept in the browser's `localStorage`** (no refresh tokens, no HttpOnly cookie), so an
  XSS bug would expose them; the CSP is the mitigation. A revoked token is checked against MongoDB on
  every request.
* **`APP_ENV=production` must be set in the deployment** for the strict JWT-secret check and to turn
  off the API docs; without it the server runs in development mode.
* **Unfixed OS vulnerabilities are not blocking.** The Debian base of the backend image has HIGH
  findings with no fixed package yet; they are listed in the Trivy job log and are picked up by
  Dependabot's base-image updates once Debian ships fixes.
* **The CSP allows `'wasm-unsafe-eval'`** because MediaPipe runs as WebAssembly, and the YouTube
  IFrame API script.
* **Static analysis and dependency scans** reduce, but do not rule out, vulnerabilities.

## 🚀 Run locally

**Prerequisites:** Python 3.13, Node 22, Docker (for MongoDB).

```bash
# 1. Database
docker run -d --name focusflow-mongo -p 27017:27017 mongo:7

# 2. Backend
cd backend
pip install -r requirements-dev.txt
cp .env.example .env    # optional: documents every variable
JWT_SECRET_KEY=$(python -c "import secrets; print(secrets.token_urlsafe(48))") uvicorn main:app --reload --port 8000

# 3. Frontend (new terminal)
cd frontend
npm install
npm run dev
```

Open http://localhost:3000. Vite proxies `/api` to the backend, and the camera works on `localhost` without HTTPS.

| Variable | Purpose | Default |
| --- | --- | --- |
| `MONGO_URI` | MongoDB connection string | `mongodb://localhost:27017/focusflow_db` |
| `JWT_SECRET_KEY` | Token signing key (32+ characters; required in production) | random per process in development (sessions reset on restart) |
| `APP_ENV` | `production` enforces a strong `JWT_SECRET_KEY` and turns off `/docs` | `development` |
| `CORS_ORIGINS` | Comma-separated origins allowed to call the API (`*` is refused) | `http://localhost:3000` in development, none in production |
| `FORWARDED_CLIENT_IP_POSITION` | Client IP position in `X-Forwarded-For` from the right, for rate limiting | `0` (connection address) |

## 🧪 Tests

```bash
cd frontend && npm test
cd backend && pytest
```

77 frontend unit tests cover the scoring model, concentration signals, intervention timing, history
stats and routing. 65 backend tests run against an in-memory MongoDB (mongomock-motor) and cover
registration and login, valid/missing/tampered/expired/wrongly-signed tokens, logout revocation,
password change, the brute-force lockout, rate limiting, CORS, security headers, error responses and
NoSQL-injection attempts.

## ☁️ Deploy

Images are built with Cloud Build and stored in Artifact Registry:

```bash
gcloud builds submit backend  --region=europe-west1 --tag=europe-west1-docker.pkg.dev/PROJECT_ID/focusflow/backend:TAG
gcloud builds submit frontend --region=europe-west1 --tag=europe-west1-docker.pkg.dev/PROJECT_ID/focusflow/frontend:TAG
```

Then point the Cloud Run services at the new tag. The frontend service runs with `BACKEND_URL=none`, because in the cloud the load balancer routes `/api`, not nginx.

## 📁 Project structure

```
backend/
  main.py            FastAPI app, error handlers, DB indexes
  security.py        JWT creation and validation
  routers/           auth · content · sessions endpoints
  controllers/       request handling
  models/            MongoDB access
  schemas/           Pydantic validation
frontend/
  src/pages/         Auth · Library · Reader · History
  src/useAttentionTracker.js   camera + MediaPipe face landmarker
  src/attentionScore.js        head pose, gaze, eye and mouth signals
  src/concentration.js         engagement signals: blinks, yawns, talking
  src/interventions.js         when to chime, duck or pause
  nginx.conf         static hosting (+ /api proxy in docker compose)
```

---

<div align="center">
Built for the Power Tech 2026 Full-Stack Project · Google × Reichman University AI Tech School
</div>
