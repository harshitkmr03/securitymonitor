# 🛡️ Security Monitor

[![SecurityMonitor CI](https://github.com/harshitkmr03/securitymonitor/actions/workflows/ci.yml/badge.svg)](https://github.com/harshitkmr03/securitymonitor/actions/workflows/ci.yml)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.5.16-brightgreen)](https://spring.io/projects/spring-boot)
[![Spring Security](https://img.shields.io/badge/Spring%20Security-6.x-blue)](https://spring.io/projects/spring-security)
[![Java](https://img.shields.io/badge/Java-25-orange)](https://openjdk.org/projects/jdk/25/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16+-blue)](https://www.postgresql.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Security Monitor** (**Secure Access Log & Threat Analyzer — SALTA**) is a full-stack security monitoring application built with **Spring Boot 3**, **Spring Security 6**, **PostgreSQL**, and an embedded **web operations dashboard**. It provides stateless JWT authentication, role-based access control, audit logging, configurable brute-force lockout, threat triage, and 24-hour login analytics.

**Live Demo:** [securitymonitor.harshitkumar.in](https://securitymonitor.harshitkumar.in/) · [Render fallback](https://securitymonitor-cud4.onrender.com/) · [Health status](https://securitymonitor.harshitkumar.in/actuator/health)

---

## 🚀 Key Features

*   **Built-in Web Operations Dashboard (`/`):** Embedded static web UI (`index.html`, `styles.css`, `app.js`) with one-click **Interactive Live Demo** mode, sign-in/registration, role-aware navigation, 24-hour login activity chart, top offending IPs, **real-time SSE event stream**, filterable/paginated access logs with **CSV export**, interactive threat triage with **AI/heuristic incident summary**, and user lock/unlock controls.
*   **Stateless JWT + Refresh Token Lifecycle & RBAC:** BCrypt password hashing, JJWT `0.12.6` HMAC-SHA256 access tokens carrying `tokenVersion` claims (`USER`, `ADMIN`), rotating opaque refresh tokens stored as SHA-256 hashes, instant session invalidation on logout or account lock, and method-level `@PreAuthorize` enforcement.
*   **Proxy-Aware Sliding-Window Brute-Force & Rate-Limit Defense:** `server.forward-headers-strategy=framework` resolves real client IPs behind reverse proxies; **Bucket4j** token-bucket rate limiting protects `/api/auth/**` (`429 Too Many Requests` + `Retry-After`); transactional pessimistic-locked brute-force detection locks an account and creates a `HIGH`-severity `ThreatAlert` after 3 failed login attempts within 5 minutes.
*   **Versioned Schema & Real PostgreSQL Testing:** **Flyway** migrations (`V1__init.sql`, `V2__refresh_tokens_and_token_version.sql`) with `ddl-auto=validate`, plus **Testcontainers** (`PostgreSQLContainer`) integration tests alongside fast H2 tests.
*   **Observability & Async Alerting:** `X-Request-Id` MDC correlation IDs across logs and JSON `ErrorResponse`s, structured ECS JSON console logging in `prod` profile, **Micrometer + Prometheus** metrics (`/actuator/prometheus`), and async webhook notifications (`APP_ALERT_WEBHOOK_URL`) on `HIGH`/`CRITICAL` threats.
*   **API Documentation & Health Checks:** Interactive OpenAPI 3.0 / Swagger UI at `/swagger-ui.html` and Spring Boot Actuator health endpoint at `/actuator/health`.
*   **CI/CD & Container Publishing:** Automated Maven verification (`SecurityMonitor CI`) and GitHub Container Registry publishing (`ghcr.io/harshitkmr03/securitymonitor:latest`) via GitHub Actions.

---

## 🆕 Latest Updates

**December 2026**

- Added a complete embedded web operations dashboard at `/`, including sign-in and registration, role-aware navigation, access-log views, threat triage, and account unlock controls.
- Added visibility toggles for usernames and passwords on both sign-in and registration forms.
- Added 24-hour login analytics to the dashboard with total, successful, failed, and blocked counts, hourly activity, and top offending IPs.
- Made the dashboard assets (`/index.html`, `/styles.css`, `/app.js`) and Swagger UI publicly accessible while keeping all protected APIs secured by JWT and RBAC.
- Improved 24-hour analytics compatibility for H2 integration tests and PostgreSQL result mappings.
- Added integration coverage for public dashboard and Swagger endpoints.
- Added a Render Blueprint for a public demo deployment with managed PostgreSQL and a custom-domain configuration.

---

## 🏗️ System Architecture

```mermaid
graph TD
    Client["Web Dashboard (/) / Swagger UI / API Client"] -->|HTTP + Bearer JWT| SecurityFilter["Spring Security Filter Chain"]
    SecurityFilter -->|Validate JWT| JWT["JwtFilter & JwtUtil"]
    JWT -->|Authorized| Controller["REST & Web Controllers"]
    Controller -->|Business Logic| Service["Services (User, Log, Threat, Analytics)"]
    Service -->|3 Fails in 5m| Alert["Lock User & Create ThreatAlert"]
    Service -->|JPA / Native Queries| Repo["JPA Repositories"]
    Repo -->|SQL| DB[("PostgreSQL (or H2 in tests)")]
```

---

## 🛠️ Tech Stack

*   **Language:** Java 25 (LTS)
*   **Framework:** Spring Boot 3.5.16 (`Web`, `Data JPA`, `Security`, `Validation`, `Actuator`)
*   **Authentication:** Spring Security 6, JJWT `0.11.5`, BCrypt
*   **Database:** PostgreSQL 16 (production / Docker Compose), H2 in PostgreSQL mode (tests)
*   **Frontend:** Embedded Vanilla HTML, CSS, and JavaScript (`src/main/resources/static/`)
*   **API Docs:** Springdoc OpenAPI `2.10.1`
*   **Build & CI/CD:** Maven, Docker, Docker Compose, GitHub Actions, GitHub Container Registry (GHCR)

---

## 📡 API & Web Endpoints

| Access | Method & Path | Description |
| :--- | :--- | :--- |
| Public | `GET /`, `/index.html`, `/styles.css`, `/app.js` | Built-in Security Monitor web dashboard (`/` redirects to `/index.html`) |
| Public | `GET /swagger-ui.html`, `/swagger-ui/**`, `/v3/api-docs/**` | Interactive OpenAPI / Swagger UI documentation |
| Public | `GET /actuator/health` | Application health status (`show-details=never`) |
| `ADMIN` | `GET /actuator/prometheus`, `/actuator/metrics` | Prometheus scrape endpoint & JVM/security metrics |
| Public | `POST /api/auth/register` | Register a new `USER` account |
| Public | `POST /api/auth/login` | Authenticate and receive access + refresh tokens |
| Public | `POST /api/auth/refresh` | Rotate a refresh token for a new token pair |
| Public | `POST /api/auth/logout` | Revoke refresh token and bump user `tokenVersion` |
| Public | `GET /api/auth/demo/status`, `POST /api/auth/demo/login` | Check demo status and sign in as seeded demo `USER`/`ADMIN` (when `APP_DEMO_SEED=true`) |
| `USER` / `ADMIN` | `GET /api/my/logs` | View paginated personal access logs (filterable by `status`, `ipAddress`, `from`, `to`) |
| `ADMIN` | `GET /api/logs`, `GET /api/logs/export` | View paginated access logs or export filtered logs as CSV |
| `ADMIN` | `GET /api/threats` | List paginated threat alerts ordered by newest first |
| `ADMIN` | `PATCH /api/threats/{id}` | Triage/resolve a threat alert (`status`, `severity`, `resolutionNotes`) |
| `ADMIN` | `POST /api/threats/{id}/summary` | Generate heuristic or LLM-enriched incident summary & remediation guidance |
| `ADMIN` | `GET /api/admin/users` | List paginated user accounts and lock statuses |
| `ADMIN` | `POST /api/admin/users/{id}/lock`, `.../unlock` | Lock (revoking active sessions) or unlock a user account |
| `ADMIN` | `GET /api/analytics/summary` | 24-hour login totals, hourly timeline, open threats, locked count, top offending IPs |
| `ADMIN` | `GET /api/stream/events` | Real-time SSE stream of `access-log`, `threat-alert`, and `threat-updated` events |

---

## 🚦 Getting Started

### Option A: Docker Compose (Recommended)

1. **Copy the environment template**
   ```bash
   cp .env.example .env
   ```
   Update `DB_PASSWORD`, `JWT_SECRET` (at least 32 characters), and `APP_ADMIN_PASSWORD` in `.env`.

2. **Start PostgreSQL and the application**
   ```bash
   docker compose up --build
   ```

3. **Open the app**
   *   **Web Dashboard:** [http://localhost:8080/](http://localhost:8080/)
   *   **Swagger UI:** [http://localhost:8080/swagger-ui.html](http://localhost:8080/swagger-ui.html)

### Option B: Pull the Published GHCR Image

GitHub Actions publishes `ghcr.io/harshitkmr03/securitymonitor:latest` on pushes to `master`. Pull and run it against a PostgreSQL instance:

```bash
docker pull ghcr.io/harshitkmr03/securitymonitor:latest

docker run --rm -p 8080:8080 \
  -e DB_URL="jdbc:postgresql://host.docker.internal:5432/security_monitoring_db" \
  -e DB_USERNAME="postgres" \
  -e DB_PASSWORD="<database-password>" \
  -e JWT_SECRET="<at-least-32-character-secret>" \
  -e APP_ADMIN_USERNAME="admin" \
  -e APP_ADMIN_PASSWORD="<strong-admin-password>" \
  ghcr.io/harshitkmr03/securitymonitor:latest
```

### Option C: Run Locally with Maven

*   **Prerequisites:** JDK 25, Maven 3.6+ (or the included `./mvnw` / `mvnw.cmd` wrapper), PostgreSQL 15+

1. **Set environment variables** (or update defaults in `src/main/resources/application.properties`):
   `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `JWT_SECRET`, `APP_ADMIN_USERNAME`, `APP_ADMIN_PASSWORD`.

2. **Run the application**
   ```bash
   ./mvnw spring-boot:run
   ```
   On Windows PowerShell:
   ```powershell
   .\mvnw.cmd spring-boot:run
   ```

3. **Open the app**
   *   **Web Dashboard:** [http://localhost:8080/](http://localhost:8080/)
   *   **Swagger UI:** [http://localhost:8080/swagger-ui.html](http://localhost:8080/swagger-ui.html)

---

## ☁️ Public Demo on Render

The repository includes a Render Blueprint ([`render.yaml`](render.yaml)) for deploying the app and PostgreSQL database together.

1. Push or merge the Blueprint to the `master` branch.
2. Sign in to [Render](https://dashboard.render.com/blueprints), create a Blueprint, and connect this GitHub repository.
3. During initial setup, provide a strong, unique `APP_ADMIN_USERNAME` and `APP_ADMIN_PASSWORD`. Render generates the JWT secret and database credentials.
4. Deploy the Blueprint. Render will provide an `onrender.com` URL; the configured custom domain is `https://securitymonitor.harshitkumar.in`.
5. To activate the custom domain in GoDaddy, open **Domain Portfolio → DNS** for `harshitkumar.in` and add a `CNAME` record with **Name/Host** `securitymonitor` and **Value/Points to** the `onrender.com` hostname shown for the deployed Render service. Remove any conflicting DNS record for the `securitymonitor` host, then verify the domain in Render. HTTPS is provisioned automatically after verification. Leave the root (`@`) and mail records unchanged.

**Free-tier note:** This configuration is intended for a public demo, not production. Render may spin down the web service after 15 minutes without traffic, so the first request can take about a minute to wake it. The free PostgreSQL database expires 30 days after creation; upgrade it before expiry to retain the data. See [Render's free-instance limits](https://render.com/docs/free).

---

## ⚙️ Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SERVER_PORT` | `8080` | HTTP port for the Spring Boot server |
| `PORT` | *(platform-provided)* | Overrides `SERVER_PORT` when set by a hosting platform |
| `DB_URL` | `jdbc:postgresql://localhost:5432/security_monitoring_db` | PostgreSQL JDBC URL |
| `DATABASE_URL` | *(unset)* | PostgreSQL connection URI used by Render; converted to a JDBC URL at startup when `DB_URL` is unset |
| `DB_USERNAME` | `postgres` | Database username |
| `DB_PASSWORD` | `postgres` | Database password |
| `JWT_SECRET` | Dev fallback in `application.properties` | HMAC signing secret (32+ bytes recommended in production) |
| `JWT_EXPIRATION_MS` | `3600000` | JWT validity duration in milliseconds (default 1 hour) |
| `APP_ADMIN_USERNAME` | *(unset)* | Optional bootstrap `ADMIN` username (must be paired with `APP_ADMIN_PASSWORD`) |
| `APP_ADMIN_PASSWORD` | *(unset)* | Optional bootstrap `ADMIN` password |
| `BRUTEFORCE_MAX_ATTEMPTS` | `3` | Failed attempts allowed within the window before locking the account |
| `BRUTEFORCE_WINDOW_MINUTES` | `5` | Sliding-window duration in minutes for counting failed logins |
| `APP_DEMO_SEED` | `false` | Seed demo users, 24h logs, and threat alerts and enable one-click demo login |
| `APP_RATELIMIT_ENABLED` | `true` | Enable Bucket4j IP rate limiting on `/api/auth/login`, `/register`, `/refresh` |
| `APP_RATELIMIT_CAPACITY` | `20` | Max auth requests per IP per refill window |
| `APP_ALERT_WEBHOOK_URL` | *(unset)* | Optional Slack/Discord-compatible webhook URL for `HIGH`/`CRITICAL` threats |
| `OPENAI_API_KEY` | *(unset)* | Optional OpenAI-compatible key for `/api/threats/{id}/summary` LLM enrichment |
| `APP_CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://localhost:5173,https://securitymonitor.harshitkumar.in` | Comma-separated allowed CORS origins |

---

## 🧪 Testing & GitHub Actions

Integration and context tests run against an in-memory H2 database configured in PostgreSQL compatibility mode (`src/test/resources/application.properties`), so no external PostgreSQL instance is needed to run the suite:

```bash
./mvnw verify
```

*   **CI Workflow ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)):** Runs `mvn --batch-mode verify` on JDK 25 (Temurin) for pushes and pull requests to `main` or `master`, as well as manual `workflow_dispatch`.
*   **Container Workflow ([`.github/workflows/publish-container.yml`](.github/workflows/publish-container.yml)):** Builds the multi-stage non-root image from [`Dockerfile`](Dockerfile) and pushes `ghcr.io/harshitkmr03/securitymonitor:latest` on pushes to `master` affecting `pom.xml`, `src/**`, `Dockerfile`, `.dockerignore`, or the workflow file (plus manual `workflow_dispatch`).

---

## 🔒 Security Flow

1. **Registration:** `POST /api/auth/register` validates input, enforces `Role.USER`, and hashes passwords with **BCrypt**.
2. **Authentication:** `POST /api/auth/login` verifies credentials, logs the outcome, and issues a signed JWT containing the user's subject and role.
3. **Authorization:** `JwtFilter` validates `Bearer` tokens and populates `SecurityContextHolder`; `SecurityConfig` and `@PreAuthorize` restrict endpoints by role (`USER` vs `ADMIN`) and return structured JSON errors via `ErrorResponse`.
4. **Threat Detection:** When failed attempts reach `BRUTEFORCE_MAX_ATTEMPTS` within `BRUTEFORCE_WINDOW_MINUTES`, `UserService` locks the user, logs `ACCOUNT_LOCKED_BY_SYSTEM`, and creates an `OPEN` `ThreatAlert` (`HIGH` severity).

---

## 📁 Project Structure

```text
.
├── .github/workflows/
│   ├── ci.yml                     # Maven test & package CI on JDK 25
│   └── publish-container.yml      # GHCR Docker image build & publish
├── src/main/java/com/harshit/securitymonitor/
│   ├── config/                    # SecurityConfig & OpenApiConfig
│   ├── controller/                # Auth, Home, Log, MyLog, Threat, Admin, Analytics controllers
│   ├── dto/                       # LoginRequest, RegisterRequest, ErrorResponse
│   ├── entity/                    # User, Role, AccessLog, AccessStatus, ThreatAlert
│   ├── exception/                 # ApiException & GlobalExceptionHandler
│   ├── jwt/                       # JwtUtil & JwtFilter
│   ├── repository/                # JPA repositories & native PostgreSQL analytics queries
│   └── service/                   # UserService, LogService, ThreatService, AnalyticsService
├── src/main/resources/
│   ├── static/                    # Embedded web dashboard (index.html, styles.css, app.js)
│   ├── application.properties     # Runtime configuration & environment variable bindings
│   └── schema.sql                 # Idempotent PostgreSQL schema & indexes
├── src/test/java/com/harshit/securitymonitor/
│   ├── SecurityApiIntegrationTests.java
│   └── SecuritymonitorApplicationTests.java
├── Dockerfile                     # Multi-stage JDK 25 build -> non-root JRE 25 runtime
├── docker-compose.yml             # PostgreSQL 16 + backend service stack
└── .env.example                   # Environment variable template
```

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---
*Developed by [Harshit Kumar](https://github.com/harshitkmr03)*
