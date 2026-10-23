# ---- build stage ----
FROM maven:3.9-eclipse-temurin-17 AS build
WORKDIR /build
COPY unidbg-sign/pom.xml ./pom.xml
COPY unidbg-sign/src ./src
RUN mvn -q -DskipTests package && cp target/shopeesign-1.0.jar /shopeesign.jar

# ---- runtime stage ----
FROM eclipse-temurin:17-jre-jammy
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends libstdc++6 libgcc-s1 libc6 && rm -rf /var/lib/apt/lists/*
COPY --from=build /shopeesign.jar /app/shopeesign.jar
COPY com.shopee.id/base.apk /app/base.apk

EXPOSE 28953
ENTRYPOINT ["java", "-Xmx1g", "-jar", "/app/shopeesign.jar"]
CMD ["28953", "/app/base.apk"]
HEALTHCHECK --interval=30s --timeout=10s --start-period=120s --retries=3 \
  CMD sh -c 'exec 3<>/dev/tcp/127.0.0.1/28953 && printf "GET /status HTTP/1.0\r\n\r\n" >&3 && head -c 100 <&3 | grep -q ready'
