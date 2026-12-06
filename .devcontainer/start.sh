#!/usr/bin/env bash
# Starts CyberPro in a GitHub Codespace (or any machine with Docker):
#   cyberpro-db  : MySQL 8 container with a persistent volume
#   cyberpro-app : official Maven + Java 21 image running `mvn spring-boot:run` on port 8081
# Both containers restart automatically. App log:  docker logs -f cyberpro-app
cd "$(dirname "$0")/.." || exit 1
PROJECT_DIR="$(pwd)"

echo "Waiting for Docker..."
for i in $(seq 1 60); do
  docker info >/dev/null 2>&1 && break
  sleep 2
done

docker network create cyberpro-net >/dev/null 2>&1 || true

# MySQL (codespace-private credentials; port 3306 is not published)
if docker ps -a --format '{{.Names}}' | grep -qx cyberpro-db; then
  docker start cyberpro-db >/dev/null
else
  docker run -d --name cyberpro-db --network cyberpro-net --restart unless-stopped \
    -e MYSQL_DATABASE=miniproject \
    -e MYSQL_USER=cyberpro \
    -e MYSQL_PASSWORD=cyberpro-dev \
    -e MYSQL_ROOT_PASSWORD=cyberpro-dev-root \
    -v cyberpro-mysql:/var/lib/mysql \
    mysql:8.0 >/dev/null
fi

# CyberPro app: always recreated so it runs the current code
docker rm -f cyberpro-app >/dev/null 2>&1 || true
docker run -d --name cyberpro-app --network cyberpro-net --restart unless-stopped \
  -p 8081:8081 \
  -v "$PROJECT_DIR":/app -w /app \
  -v cyberpro-m2:/root/.m2 \
  -e SPRING_DATASOURCE_URL="jdbc:mysql://cyberpro-db:3306/miniproject?useSSL=false&allowPublicKeyRetrieval=true" \
  -e SPRING_DATASOURCE_USERNAME=cyberpro \
  -e SPRING_DATASOURCE_PASSWORD=cyberpro-dev \
  -e SPRING_JPA_SHOW_SQL=false \
  -e SPRING_DEVTOOLS_RESTART_ENABLED=false \
  -e LOGGING_LEVEL_ORG_SPRINGFRAMEWORK_SECURITY=INFO \
  -e LOGGING_LEVEL_ORG_SPRINGFRAMEWORK_WEB=INFO \
  -e LOGGING_LEVEL_COM_PROJECT_CYBERPRO=INFO \
  -e CYBERPRO_ADMIN_PASSWORD="${CYBERPRO_ADMIN_PASSWORD:-}" \
  -e CYBERPRO_PUBLIC_MODE="${CYBERPRO_PUBLIC_MODE:-true}" \
  maven:3.9-eclipse-temurin-21 \
  bash -c 'until (echo > /dev/tcp/cyberpro-db/3306) 2>/dev/null; do sleep 2; done; sleep 10; exec mvn -B -DskipTests spring-boot:run' \
  >/dev/null

echo "CyberPro containers started. Follow the app log with: docker logs -f cyberpro-app"
