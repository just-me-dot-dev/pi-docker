# syntax=docker/dockerfile:1

# Level 1 egress proxy for pi-docker: tinyproxy that only lets CONNECT through
# to the hosts in /etc/pi-docker/allow (one extended regex per line). It never
# decrypts traffic. The wrapper starts it, one per session.

# Alpine, pinned by digest
FROM alpine:3.25@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

# hadolint ignore=DL3018
RUN apk upgrade --no-cache \
	&& apk add --no-cache tinyproxy \
	&& find / -xdev -perm /6000 -type f -exec chmod a-s {} +

COPY --chmod=0644 tinyproxy.conf /etc/tinyproxy/tinyproxy.conf

# Numeric nobody, so runtimes can verify that the user is not root
USER 65534:65534

EXPOSE 8888

ENTRYPOINT ["tinyproxy", "-d", "-c", "/etc/tinyproxy/tinyproxy.conf"]
