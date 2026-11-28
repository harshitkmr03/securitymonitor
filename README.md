# 🛡️ Secure Access Log & Threat Analyzer (SALTA)

[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.5.16-brightgreen)](https://spring.io/projects/spring-boot)
[![Spring Security](https://img.shields.io/badge/Spring%20Security-6.x-blue)](https://spring.io/projects/spring-security)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15+-blue)](https://www.postgresql.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**SALTA** is a high-performance security monitoring backend designed to protect applications from unauthorized access and brute-force attacks. It leverages **Spring Boot 3**, **Spring Security**, and **PostgreSQL** for API protection, audit logging, and automated threat detection.

---

## 🚀 Key Features

*   **Stateless Authentication & RBAC:** Implemented with **JWT (JSON Web Tokens)** carrying role claims (`USER`, `ADMIN`) and method-level authorization.
*   **Brute-Force Mitigation:** Sliding-window protection locks accounts and creates a `ThreatAlert` after 3 failed login attempts within 5 minutes.
*   **Threat Triage & Analytics:** Admin endpoints to filter logs, resolve/triage alerts, unlock accounts, and query 24-hour login summaries.
*   **Production-Ready Architecture:** Clean separation of concerns using the **Controller-Service-Repository** pattern and **DTOs**.
*   **Global Exception Handling:** Centralized error management using `@RestControllerAdvice` to ensure secure and consistent API responses.
*   **Automated Documentation:** Fully interactive API documentation powered by **Swagger UI (OpenAPI 3.0)**.
*   **Health Monitoring:** Integrated **Spring Boot Actuator** for real-time application metrics and health checks.

---

## 🏗️ System Architecture

```mermaid
graph TD
    Client[Client / Swagger UI] -->|JWT Auth Header| SecurityFilter[Spring Security Filter Chain]
    SecurityFilter -->|Validate| JWT[JwtFilter]
    JWT -->|Authorized| Controller[REST Controller]
    Controller -->|Request DTO| Service[Business Service]
    Service -->|3 Fails in 5m| Alert[Lock User & Create ThreatAlert]
    Service -->|Entities| Repo[JPA Repository]
    Repo -->|SQL| DB[(PostgreSQL)]
```

---

## 🛠️ Tech Stack

*   **Language:** Java 25 (latest LTS)
*   **Framework:** Spring Boot 3.5.16
*   **Security:** Spring Security 6, JJWT
*   **Database:** PostgreSQL
*   **Documentation:** Springdoc-OpenAPI
*   **Build Tool:** Maven

---

## 🚦 Getting Started

### Option A: Docker Compose (Recommended)
1. **Copy the environment template**
   ```bash
   cp .env.example .env
   ```
   Set `DB_PASSWORD`, `JWT_SECRET` (32+ characters), and `APP_ADMIN_PASSWORD` in `.env`.
2. **Start PostgreSQL and the backend**
   ```bash
   docker compose up --build
   ```
3. **Access Swagger UI**
   Navigate to: [http://localhost:8080/swagger-ui/index.html](http://localhost:8080/swagger-ui/index.html)

### Option B: Run Locally with Maven
*   Prerequisites: JDK 25, Maven 3.6+, PostgreSQL 15+
1. **Configure environment variables or `src/main/resources/application.properties`** (`DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `JWT_SECRET`, `APP_ADMIN_USERNAME`, `APP_ADMIN_PASSWORD`).
2. **Run the Application**
   ```bash
   mvn spring-boot:run
   ```
3. **Access Swagger UI**
   Navigate to: [http://localhost:8080/swagger-ui/index.html](http://localhost:8080/swagger-ui/index.html)

---

## 🔒 Security Flow

1.  **Registration:** User signs up; password is encrypted using **BCrypt**.
2.  **Authentication:** User logs in; system generates a stateless JWT token.
3.  **Authorization:** Every request is intercepted by `JwtFilter` to verify the token signature and expiration.
4.  **Threat Detection:** After 3 failed login attempts, the system automatically locks the account and creates a `ThreatAlert`.

---

## 📁 Project Structure

```text
src/main/java/com/harshit/securitymonitor
├── config         # Security & OpenAPI Configurations
├── controller     # REST Endpoints
├── dto            # Data Transfer Objects (Request/Response)
├── entity         # JPA Database Entities
├── exception      # Global Error Handling
├── jwt            # Token Logic & Filters
├── repository     # Data Access Layer
└── service        # Business Logic Layer
```

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---
*Developed by [Harshit Kumar](https://github.com/harshitkmr03)*
