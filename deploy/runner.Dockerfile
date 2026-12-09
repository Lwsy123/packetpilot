# PacketPilot runner: agent + probe executor + tcpdump (on-the-wire capture) + web UI.
FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump dnsutils iproute2 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY pyproject.toml uv.lock ./
RUN pip install --no-cache-dir uv \
    && uv export --frozen --no-dev --no-hashes --no-emit-project -o /tmp/req.txt \
    && pip install --no-cache-dir -r /tmp/req.txt
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
