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

# The forge CLIs: gh for GitHub and gt for Gitea. Pinned releases, checked
# against their SHA-256. They get no token in the sandbox; the gate adds it
# on the way out, for the repositories in your forges file.
ARG TARGETARCH
ARG GH_VERSION=2.106.1
ARG GH_SHA256_AMD64=1bbab1a7006c882dcfb729ea48dd592958b0a681b38da26692018f941955266d
ARG GH_SHA256_ARM64=b661012cb007e5bb27ddc95946c1a4280d266f93af0c99cae7623b7480b72024
ARG GT_VERSION=2.1.0
ARG GT_SHA256_AMD64=9213ab0a6b955f92e8e5e6cbcff811c58d53762cac96e7a84c79061deb0c010d
ARG GT_SHA256_ARM64=a97d1bd0a3690ab6a642bf4b239bbb1ba5f2e20f06dd4664322b826780f5449e
RUN case "$TARGETARCH" in \
		amd64) gh_sha="$GH_SHA256_AMD64"; gt_sha="$GT_SHA256_AMD64" ;; \
		arm64) gh_sha="$GH_SHA256_ARM64"; gt_sha="$GT_SHA256_ARM64" ;; \
		*) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
	esac \
	&& curl -fsSL -o /tmp/gh.tar.gz "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_linux_${TARGETARCH}.tar.gz" \
	&& echo "$gh_sha  /tmp/gh.tar.gz" | sha256sum -c - \
	&& tar -xzf /tmp/gh.tar.gz --strip-components=2 -C /usr/local/bin "gh_${GH_VERSION}_linux_${TARGETARCH}/bin/gh" \
	&& curl -fsSL -o /tmp/gt "https://gitea.com/gitea/cli/releases/download/v${GT_VERSION}/gitea-cli-${GT_VERSION}-linux-${TARGETARCH}" \
	&& echo "$gt_sha  /tmp/gt" | sha256sum -c - \
	&& install -m 0755 /tmp/gt /usr/local/bin/gt \
	&& rm -f /tmp/gh.tar.gz /tmp/gt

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
	&& git config --system user.email "pi-docker@localhost" \
	&& git config --system init.defaultBranch main \
	&& git config --system pull.rebase false \
	&& git config --system fetch.prune true \
	&& git config --system push.autoSetupRemote true

# SSH does not work in the sandbox: there are no keys, and the only way out is
# an HTTP proxy. Say so, so the agent does not hunt for workarounds. Git finds
# this stub as its ssh command. Pushing goes over HTTPS with the forges file.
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
	GIT_TERMINAL_PROMPT=0 \
	GH_PROMPT_DISABLED=1 \
	GH_NO_UPDATE_NOTIFIER=1 \
	NO_UPDATE_NOTIFIER=1 \
	NPM_CONFIG_UPDATE_NOTIFIER=false

# Numeric, so runtimes can verify that the user is not root
USER 1000:1000
WORKDIR /home/pi

ENTRYPOINT ["pi"]
