#!/usr/bin/env bash
set -euo pipefail

# Enable container-safe pacman behavior under Docker/containerd seccomp profiles
sed -i 's/^#DisableSandboxSyscalls/DisableSandboxSyscalls/' /etc/pacman.conf

pacman -Syu --noconfirm
pacman -S --noconfirm --needed \
    python \
    python-fastapi \
    uvicorn \
    python-sqlalchemy \
    python-pydantic \
    python-psutil \
    python-httpx \
    python-websockets \
    python-paho-mqtt \
    python-cryptography \
    python-qrcode \
    python-pillow \
    python-aiosqlite \
    python-multipart \
    nmap \
    gping \
    speedtest-cli \
    glances \
    htop \
    btop \
    iproute2 \
    iputils \
    avahi \
    sqlite

# Clean pacman cache to keep image lightweight
pacman -Scc --noconfirm
rm -rf /var/cache/pacman/pkg/* /tmp/*
