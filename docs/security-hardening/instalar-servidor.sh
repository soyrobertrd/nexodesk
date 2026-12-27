#!/usr/bin/env bash
# Instala y arranca el servidor RustDesk (hbbs + hbbr) en Ubuntu/Debian.
# Uso, en el servidor, desde la carpeta que contiene docker-compose.yml:
#   sudo bash instalar-servidor.sh
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "Ejecuta con sudo." >&2
  exit 1
fi
cd "$(dirname "$0")"
[ -f docker-compose.yml ] || { echo "Falta docker-compose.yml en esta carpeta." >&2; exit 1; }

echo "== 1/4 Docker"
if ! command -v docker >/dev/null 2>&1; then
  apt-get update
  apt-get install -y docker.io docker-compose-v2 || apt-get install -y docker.io docker-compose-plugin
fi
systemctl enable --now docker
docker compose version

echo "== 2/4 Firewall (UFW)"
apt-get install -y ufw
# SSH primero: si se activa UFW sin esta regla, pierdes el acceso al servidor.
ufw allow OpenSSH
ufw allow 21115:21117/tcp
ufw allow 21116/udp
# 21118/21119 son el WebSocket del cliente web (solo Server Pro): cerrados.
ufw deny 21118:21119/tcp
ufw --force enable
ufw status verbose

echo "== 3/4 Arranque de hbbs y hbbr"
mkdir -p data
chmod 700 data
docker compose pull
docker compose up -d

echo "== 4/4 Clave pública"
for _ in $(seq 1 30); do
  [ -s data/id_ed25519.pub ] && break
  sleep 1
done
if [ ! -s data/id_ed25519.pub ]; then
  echo "hbbs no generó la clave. Revisa: docker compose logs hbbs" >&2
  exit 1
fi
chmod 600 data/id_ed25519
docker compose ps
echo
echo "Clave pública (cópiala en el campo Key de cada cliente):"
cat data/id_ed25519.pub
echo
