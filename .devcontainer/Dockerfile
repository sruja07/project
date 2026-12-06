FROM mcr.microsoft.com/devcontainers/java:1-21-bookworm

# The base image ships a Yarn apt source whose signing key has expired, which makes every
# `apt-get update` (and therefore dev container features such as sshd) fail. CyberPro does not use Yarn.
RUN grep -rl "dl.yarnpkg.com" /etc/apt/sources.list.d/ 2>/dev/null | xargs -r rm -f \
    && apt-get update \
    && rm -rf /var/lib/apt/lists/*
