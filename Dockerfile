FROM eclipse-temurin:25-jdk AS build
WORKDIR /build
COPY mvnw pom.xml ./
COPY .mvn .mvn
RUN sed -i 's/\r$//' mvnw .mvn/wrapper/maven-wrapper.properties && chmod +x mvnw && ./mvnw dependency:go-offline -B
COPY src src
RUN ./mvnw package -DskipTests -B

FROM eclipse-temurin:25-jre AS runtime-base
WORKDIR /app
RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser
ENV PORT=8081
EXPOSE 8081
ENTRYPOINT ["java", "-jar", "app.jar"]

FROM runtime-base AS prebuilt

COPY --chown=appuser:appgroup docker-jar/app.jar app.jar
USER appuser

FROM runtime-base AS runtime

COPY --from=build --chown=appuser:appgroup /build/target/auth-service-*.jar app.jar
USER appuser
