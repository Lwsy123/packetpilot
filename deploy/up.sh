#!/bin/sh
# Start the PacketPilot Docker testbed (Colima VM + Compose) and the web UI on http://127.0.0.1:7860
set -e
cd "$(dirname "$0")"
colima status >/dev/null 2>&1 || colima start --cpu 4 --memory 6 --disk 20 --vm-type vz --mount-type virtiofs \
    --mount "$(cd .. && pwd):w"
docker-compose up -d --build
echo "UI: http://127.0.0.1:7860"
