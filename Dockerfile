FROM maven:3.9.9-eclipse-temurin-17 AS build
WORKDIR /workspace

COPY pom.xml ./
COPY src/main/java/ ./src/main/java/
COPY src/main/resources/schema.sql ./src/main/resources/schema.sql
RUN mvn -B -DskipTests package

FROM eclipse-temurin:17-jre
WORKDIR /app

COPY --from=build /workspace/target/securitymonitor-0.0.1-SNAPSHOT.jar ./app.jar

ENV SERVER_PORT=8080 \
    SPRING_SQL_INIT_MODE=always

USER 10001:10001
EXPOSE 8080

ENTRYPOINT ["java", "-jar", "/app/app.jar"]
