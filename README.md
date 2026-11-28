# 🛡️ Secure Authentication & Threat Detection System

[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.2.5-brightgreen)](https://spring.io/projects/spring-boot)
[![Spring Security](https://img.shields.io/badge/Spring%20Security-6.x-blue)](https://spring.io/projects/spring-security)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15+-blue)](https://www.postgresql.org/)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**SALTA** is a high-performance security monitoring backend designed to protect applications from unauthorized access and brute-force attacks. It leverages **Spring Boot 3** for robust API management and **PostgreSQL Triggers** for high-efficiency, database-level threat detection.

---

## 🚀 Key Features

*   **Stateless Authentication:** Implemented with **JWT (JSON Web Tokens)** for scalable, secure session management.
*   **Brute-Force Mitigation:** Hybrid protection using PL/pgSQL triggers to automatically flag and block suspicious login patterns.
*   **Production-Ready Architecture:** Clean separation of concerns using the **Controller-Service-Repository** pattern and **DTOs**.
*   **Global Exception Handling:** Centralized error management using `@RestControllerAdvice` to ensure secure and consistent API responses.
*   **Automated Documentation:** Fully interactive API documentation powered by **Swagger UI (OpenAPI 3.0)**.
*   **Health Monitoring:** Integrated **Spring Boot Actuator** for real-time application metrics and health checks.

---

## 🏗️ System Architecture

```mermaid
graph TD
    Client[Client/Frontend] -->|JWT Auth Header| SecurityFilter[Spring Security Filter Chain]
    SecurityFilter -->|Validate| JWT[JwtFilter]
    JWT -->|Authorized| Controller[REST Controller]
    Controller -->|Request DTO| Service[Business Service]
    Service -->|Entities| Repo[JPA Repository]
    Repo -->|SQL| DB[(PostgreSQL)]
    DB -->|Trigger| Alert[Threat Alert System]
```

---

## 🛠️ Tech Stack

*   **Language:** Java 17
*   **Framework:** Spring Boot 3.2.5
*   **Security:** Spring Security 6, JJWT
*   **Database:** PostgreSQL
*   **Documentation:** Springdoc-OpenAPI
*   **Build Tool:** Maven

---

## 🚦 Getting Started

### Prerequisites
*   JDK 17 or higher
*   Maven 3.6+
*   PostgreSQL 15+

### Installation & Setup

1. **Clone the repository**
   ```bash
   git clone https://github.com/harshitkmr03/securitymonitor.git
   cd securitymonitor
   ```

2. **Configure Database**
   Set the database and JWT environment variables in your shell; do not commit credentials:
   ```powershell
   $env:SPRING_DATASOURCE_URL = "jdbc:postgresql://localhost:5432/security_monitoring_db"
   $env:SPRING_DATASOURCE_USERNAME = "<database-user>"
   $env:SPRING_DATASOURCE_PASSWORD = "<database-password>"
   $env:JWT_SECRET = "<random-secret-at-least-32-bytes-long>"
   ```

3. **Run the Application**
   ```bash
   mvn spring-boot:run
   ```

4. **Access Swagger UI**
   Navigate to: [http://localhost:8080/swagger-ui/index.html](http://localhost:8080/swagger-ui/index.html)

---

## 🔒 Security Flow

1.  **Registration:** User signs up; password is encrypted using **BCrypt**.
2.  **Authentication:** User logs in; system generates a stateless JWT token.
3.  **Authorization:** Every request is intercepted by `JwtFilter` to verify the token signature and expiration.
4.  **Threat Detection:** After 3 failed login attempts, the database trigger automatically locks the account and creates a `ThreatAlert`.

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

## GitHub Actions

The **SecurityMonitor CI** workflow runs Maven tests and packages the app on pushes and pull requests to `main` or `master`. Start it manually from **Actions → SecurityMonitor CI → Run workflow**.

## Docker image

The GitHub Actions workflow publishes `ghcr.io/harshitkmr03/securitymonitor:latest`. Pull it into Docker Desktop with:

```powershell
docker pull ghcr.io/harshitkmr03/securitymonitor:latest
```

The container requires an external PostgreSQL database and a `JWT_SECRET` of at least 32 bytes. For a database running on the Windows host, start the container with:

```powershell
docker run --rm -p 8080:8080 `
  -e SPRING_DATASOURCE_URL="jdbc:postgresql://host.docker.internal:5432/security_monitoring_db" `
  -e SPRING_DATASOURCE_USERNAME="<database-user>" `
  -e SPRING_DATASOURCE_PASSWORD="<database-password>" `
  -e JWT_SECRET="<at-least-32-character-secret>" `
  ghcr.io/harshitkmr03/securitymonitor:latest
```

The container image deliberately excludes `src/main/resources/application.properties`; provide configuration at run time instead. In GitHub, run **Actions → Publish SecurityMonitor image → Run workflow** to publish an updated image.

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---
*Developed by [Harshit Kumar](https://github.com/harshitkmr03)*
