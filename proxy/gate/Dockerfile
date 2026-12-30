# syntax=docker/dockerfile:1

# Egress proxies for pi-docker levels 2 and 3: mitmproxy with the pi-gate
# addon. It decrypts the agent's traffic with a CA that exists only for one
# session, pins provider hosts to your own credentials, masks secrets and
# personal data, makes the web read-only and, at level 3, scans pages for
# prompt injections. The wrapper starts one per session.
#
# Two targets:
#   gate   level 2, without the classifier
#   guard  level 3: gate plus pi-guard's classifier and its model

# uv binaries, pinned by digest
FROM ghcr.io/astral-sh/uv:0.14.0@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f AS uv

# Python on Debian trixie, pinned by digest
FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS gate

# Security updates of the base image. pip and its bundled wheels are not
# needed and only add vulnerable copies of other packages.
RUN apt-get update -o APT::Update::Error-Mode=any \
	&& apt-get upgrade -y --no-install-recommends \
	&& rm -rf /var/lib/apt/lists/* \
	&& python -m pip uninstall -y -q pip \
	&& rm -rf /usr/local/lib/python3.*/ensurepip

WORKDIR /opt/pi-gate
ENV UV_PROJECT_ENVIRONMENT=/opt/pi-gate/.venv \
	UV_COMPILE_BYTECODE=1 \
	UV_LINK_MODE=copy \
	UV_PYTHON_DOWNLOADS=never

# Install the locked dependencies, then the addon itself. uv and its cache
# are mounted for the build only and never end up in the image.
COPY pyproject.toml uv.lock ./
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
	--mount=type=cache,target=/root/.cache/uv \
	uv sync --frozen --no-dev --no-install-project
COPY pi_gate ./pi_gate
COPY entry.py ./
# COPY keeps the modes of your checkout, which a strict umask makes unreadable
RUN chmod -R a+rX pyproject.toml uv.lock pi_gate entry.py
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
	--mount=type=cache,target=/root/.cache/uv \
	uv sync --frozen --no-dev \
	&& find / -xdev -perm /6000 -type f -exec chmod a-s {} +

ENV PATH=/opt/pi-gate/.venv/bin:$PATH \
	PYTHONUNBUFFERED=1 \
	HOME=/tmp \
	PI_GATE_GUARD_DIR=""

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

FROM gate AS guard

# Add the classifier's libraries to the same environment
USER 0:0
RUN --mount=from=uv,source=/uv,target=/usr/local/bin/uv \
	--mount=type=cache,target=/root/.cache/uv \
	uv sync --frozen --no-dev --extra guard

# pi-guard's classifier: ProtectAI DeBERTa v3 prompt injection v2 (Apache
# 2.0), ONNX export, pinned by revision and checksum
ADD --checksum=sha256:f0ea7f239f765aedbde7c9e163a7cb38a79c5b8853d3f76db5152172047b228c \
	--chmod=644 https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/onnx/model.onnx /opt/pi-gate/model/model.onnx
ADD --checksum=sha256:752fe5f0d5678ad563e1bd2ecc1ddf7a3ba7e2024d0ac1dba1a72975e26dff2f \
	--chmod=644 https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/resolve/90c9989b1a342275dd0d1a95aad283c04e075671/onnx/tokenizer.json /opt/pi-gate/model/tokenizer.json
RUN chmod 755 /opt/pi-gate/model

ENV PI_GATE_GUARD_DIR=/opt/pi-gate/model
USER 65534:65534
