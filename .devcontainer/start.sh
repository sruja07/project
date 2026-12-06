#!/usr/bin/env bash
# Starts CyberPro inside the codespace as soon as MySQL accepts connections.
# Log: /tmp/cyberpro.log   (the first-start admin password is printed there)
cd "$(dirname "$0")/.." || exit 1

echo "Waiting for MySQL on db:3306 ..."
for i in $(seq 1 90); do
  if (echo > /dev/tcp/db/3306) >/dev/null 2>&1; then
    echo "MySQL is up."
    break
  fi
  sleep 2
done

exec mvn -q -B -DskipTests spring-boot:run
