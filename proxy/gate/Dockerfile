# syntax=docker/dockerfile:1

# Level 2 egress proxy for pi-docker: mitmproxy with the pi-gate addon. It
# decrypts the agent's traffic with a CA that exists only for one session,
# pins provider hosts to your own credentials and masks secrets and personal
# data. The wrapper starts it, one per session.

# uv binaries, pinned by digest
FROM ghcr.io/astral-sh/uv:0.13.10@sha256:a3ea1357342c1a4bf9a0c53a3deb1b55379aefa037338d8113d5771efa01774f AS uv

# Python on Debian trixie, pinned by digest
FROM python:3.13-slim-trixie@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

COPY --from=uv /uv /usr/local/bin/

# Install the locked dependencies, then the addon itself
WORKDIR /opt/pi-gate
ENV UV_PROJECT_ENVIRONMENT=/opt/pi-gate/.venv \
	UV_COMPILE_BYTECODE=1 \
	UV_LINK_MODE=copy \
	UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project
COPY pi_gate ./pi_gate
COPY entry.py ./
RUN uv sync --frozen --no-dev \
	&& rm /usr/local/bin/uv \
	&& find / -xdev -perm /6000 -type f -exec chmod a-s {} +

ENV PATH=/opt/pi-gate/.venv/bin:$PATH \
	PYTHONUNBUFFERED=1 \
	HOME=/tmp

# Numeric nobody; the wrapper runs it as your user so the session CA files
# belong to you
USER 65534:65534

EXPOSE 8888

# Lazy connections: nothing, not even a DNS lookup, leaves the proxy before
# the gate decided on the request
ENTRYPOINT ["mitmdump", \
	"--listen-port", "8888", \
	"--set", "confdir=/run/pi-gate/ca", \
	"--set", "connection_strategy=lazy", \
	"--set", "block_global=false", \
	"--set", "termlog_verbosity=warn", \
	"--set", "flow_detail=0", \
	"--scripts", "/opt/pi-gate/entry.py"]
