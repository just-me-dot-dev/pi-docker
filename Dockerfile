# syntax=docker/dockerfile:1

# Hardened image for the pi coding agent.
# Build it with `bin/pi-docker --build`. Run it only through the wrapper, which
# adds the runtime hardening (read-only root, dropped capabilities, limits).

# uv binaries, pinned by digest
FROM ghcr.io/astral-sh/uv:0.13.13@sha256:b22461f453ec935bce4a4c3f81f6a0b108868936a28d19ba268187a561bb27af AS uv

# Node.js LTS on Debian trixie, pinned by digest
FROM node:24-trixie-slim@sha256:83079001d4ca6bf276035aa1c7b819b9542fc87a858a4fdc52ccc014bbf92143

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

# Security updates of the base image, and the tools the agent works with. pi
# uses the system rg and fdfind instead of downloading its own copies.
# hadolint ignore=DL3008
RUN apt-get update \
	&& apt-get upgrade -y --no-install-recommends \
	&& apt-get install -y --no-install-recommends \
		bash \
		ca-certificates \
		curl \
		fd-find \
		git \
		jq \
		less \
		procps \
		python3 \
		ripgrep \
	&& rm -rf /var/lib/apt/lists/*

COPY --from=uv /uv /uvx /usr/local/bin/

# Install pi as root, so the agent cannot modify its own code. The release
# and its whole dependency tree are locked with hashes in npm/, and no
# install scripts run.
COPY npm/package.json npm/package-lock.json /opt/pi/
RUN npm --prefix /opt/pi ci --omit=dev --ignore-scripts --no-audit --no-fund \
	&& ln -s /opt/pi/node_modules/.bin/pi /usr/local/bin/pi \
	&& npm cache clean --force \
	&& rm -rf /root/.npm /tmp/*

# Turn the stock "node" user (UID/GID 1000) into the unprivileged "pi" user
RUN usermod --login pi --home /home/pi --move-home node \
	&& groupmod --new-name pi node

# System-wide git defaults. The workspace is owned by the host user, so git
# must trust it. The identity is a fallback; the wrapper passes the host one.
RUN git config --system safe.directory '*' \
	&& git config --system user.name "pi-docker" \
	&& git config --system user.email "pi-docker@localhost"

# SSH does not work in the sandbox: there are no keys, and the only way out is
# an HTTP proxy. Say so, so the agent does not hunt for workarounds. Git finds
# this stub as its ssh command.
COPY --chmod=0755 image/ssh-stub /usr/local/bin/ssh
RUN ln -s ssh /usr/local/bin/scp \
	&& ln -s ssh /usr/local/bin/sftp

# The extension that shows the update notice inside pi. Root-owned, so the
# agent cannot change it, and loaded by the wrapper with --extension.
RUN mkdir -p /usr/local/lib/pi-docker \
	&& chmod 0755 /usr/local/lib/pi-docker
COPY --chmod=0644 image/update-notice.ts /usr/local/lib/pi-docker/update-notice.ts

# Remove setuid and setgid bits, so nothing can gain privileges
RUN find / -xdev -perm /6000 -type f -exec chmod a-s {} +

ENV HOME=/home/pi \
	LANG=C.UTF-8 \
	PI_SKIP_VERSION_CHECK=1 \
	PI_TELEMETRY=0 \
	PI_SELF_UPDATE_COMMAND="echo pi-docker: leave pi and run pi-docker --update on the host" \
	PI_CLIPBOARD_OSC52=1 \
	NO_UPDATE_NOTIFIER=1 \
	NPM_CONFIG_UPDATE_NOTIFIER=false

# Numeric, so runtimes can verify that the user is not root
USER 1000:1000
WORKDIR /home/pi

ENTRYPOINT ["pi"]
