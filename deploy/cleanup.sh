#!/bin/sh
# Remove everything the Docker testbed added to this Mac (containers, images, the Colima VM, CLI tools).
cd "$(dirname "$0")"
docker-compose down --rmi all --volumes 2>/dev/null || true
colima delete -f 2>/dev/null || true
brew uninstall colima lima docker docker-compose 2>/dev/null || true
rm -rf ~/.colima ~/.lima ~/.docker
echo "Testbed removed. uv/Python (installed earlier) remain: brew uninstall uv && rm -rf ~/.local/share/uv"
