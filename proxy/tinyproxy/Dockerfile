# syntax=docker/dockerfile:1

# Level 1 egress proxy for pi-docker: tinyproxy that only lets CONNECT through
# to the hosts in /etc/pi-docker/allow (one extended regex per line). It never
# decrypts traffic. The wrapper starts it, one per session.

# Alpine, pinned by digest
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f

# hadolint ignore=DL3018
RUN apk add --no-cache tinyproxy \
	&& find / -xdev -perm /6000 -type f -exec chmod a-s {} +

COPY tinyproxy.conf /etc/tinyproxy/tinyproxy.conf

# Numeric nobody, so runtimes can verify that the user is not root
USER 65534:65534

EXPOSE 8888

ENTRYPOINT ["tinyproxy", "-d", "-c", "/etc/tinyproxy/tinyproxy.conf"]
