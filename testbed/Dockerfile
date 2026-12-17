# One build, four roles. Build context is the repository root.
FROM node:22-bookworm-slim AS base
WORKDIR /opt/imon
COPY package.json ./
COPY bin ./bin
COPY src ./src
COPY console ./console
RUN chmod +x bin/imon.mjs && ln -s /opt/imon/bin/imon.mjs /usr/local/bin/imon

# Alert console (dashboard + webhook receiver)
FROM base AS console
ENV CONSOLE_DATA=/data
EXPOSE 8080
CMD ["node", "/opt/imon/console/server.mjs"]

# Administrator's signing station: holds the private key, never the monitored
# data. imon is on PATH; no entrypoint, so the testbed driver can run imon and
# shell commands alike.
FROM base AS admin
COPY testbed/target/policy.json /etc/imon/policy.json
CMD ["imon"]

# Attacker workstation
FROM debian:bookworm-slim AS attacker
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client sshpass curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY testbed/scenarios /scenarios
RUN chmod +x /scenarios/*.sh
CMD ["sleep", "infinity"]

# Monitored server: SSH, sudo, cron, a vulnerable web app, auditd and the agent
FROM base AS target
RUN apt-get update \
 && apt-get install -y --no-install-recommends auditd openssh-server sudo cron procps \
 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash -G sudo deploy \
 && useradd -m -s /bin/bash alice \
 && echo 'deploy:Deploy#2026' | chpasswd \
 && echo 'alice:Alice#2026' | chpasswd \
 && mkdir -p /root/.ssh /home/deploy/.ssh /var/www/html /run/sshd /var/log/imon /var/lib/imon /etc/imon \
 && echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpsAdminKeyForLabOnlyxxxxxxxxxxxxxxxxxxxxx ops@company' > /root/.ssh/authorized_keys \
 && chmod 700 /root/.ssh && chmod 600 /root/.ssh/authorized_keys \
 && chown -R deploy:deploy /home/deploy/.ssh && chmod 700 /home/deploy/.ssh \
 && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config \
 && printf 'Welcome to web01 (testbed). Authorized use only.\n' > /etc/motd
COPY testbed/target/webapp /opt/webapp
COPY testbed/target/www/ /var/www/html/
COPY testbed/target/policy.json /etc/imon/policy.json
COPY testbed/target/imon-service /usr/local/sbin/imon-service
COPY testbed/target/entrypoint.sh /entrypoint.sh
RUN chmod 755 /usr/local/sbin/imon-service /entrypoint.sh \
 && chown -R www-data:www-data /var/www/html
EXPOSE 22 8000
ENTRYPOINT ["/entrypoint.sh"]
