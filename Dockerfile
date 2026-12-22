FROM eclipse-temurin:25-jdk

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends softhsm2 && \
    rm -rf /var/lib/apt/lists/*

ENV SOFTHSM2_CONF=/etc/softhsm/softhsm2.conf

COPY . .

RUN chmod +x mvnw
RUN ./mvnw -DskipTests package
RUN jar tf target/*.jar | grep "BOOT-INF/classes/geoip/GeoLite2-City.mmdb"

EXPOSE 8080

ENTRYPOINT ["sh", "-c", "java -jar target/*.jar"]
