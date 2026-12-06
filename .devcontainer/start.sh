#!/usr/bin/env bash
# Starts CyberPro as soon as MySQL accepts connections.
# In Codespaces this runs in the "cyberpro" container; its log is /workspaces/cyberpro.log
# (the first-start admin password is printed there).
cd "$(dirname "$0")/.." || exit 1

echo "Waiting for MySQL on db:3306 ..."
for i in $(seq 1 90); do
  if (echo > /dev/tcp/db/3306) >/dev/null 2>&1; then
    echo "MySQL is up."
    break
  fi
  sleep 2
done
# MySQL opens its port a moment before it accepts logins on first start
sleep 5

exec mvn -B -DskipTests spring-boot:run
