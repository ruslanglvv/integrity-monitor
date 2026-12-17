#!/bin/sh
# Boots the monitored server: audit subsystem, SSH, cron, the web app and,
# once an administrator has installed a signed baseline, the integrity agent.
set -u

mkdir -p /var/log/audit /run/imon
auditd -s nochange 2>/dev/null || echo "[entrypoint] auditd failed to start; attribution will be unavailable"
auditctl -e 1 >/dev/null 2>&1 || true

/usr/sbin/sshd
cron

# Deliberately vulnerable web application, running as www-data.
setpriv --reuid=www-data --regid=www-data --init-groups \
  node /opt/webapp/server.mjs >> /var/log/webapp.log 2>&1 &

# Shared secret that authenticates this agent's alerts to the console.
umask 077
printf '%s' "${IMON_WEBHOOK_SECRET:-}" > /run/imon/webhook.secret
umask 022

(
  while [ ! -s /var/lib/imon/baseline.json ] || [ ! -s /var/lib/imon/admin.pub ]; do sleep 1; done
  /usr/local/sbin/imon-service start
) &

echo "[entrypoint] web01 ready (ssh :22, web :8000)"
exec sleep infinity
