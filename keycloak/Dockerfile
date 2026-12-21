# Keycloak with the one-time enrollment required actions (keycloak/onetime-enroll).
ARG KEYCLOAK_TAG=26.4
FROM maven:3.9-eclipse-temurin-21 AS build
ARG KEYCLOAK_VERSION=26.4.7
WORKDIR /src
COPY onetime-enroll/pom.xml .
RUN mvn -q -B dependency:go-offline -Dkeycloak.version=${KEYCLOAK_VERSION}
COPY onetime-enroll/src ./src
RUN mvn -q -B package -Dkeycloak.version=${KEYCLOAK_VERSION}

FROM keycloak/keycloak:${KEYCLOAK_TAG}
COPY --from=build /src/target/onetime-enroll.jar /opt/keycloak/providers/onetime-enroll.jar
