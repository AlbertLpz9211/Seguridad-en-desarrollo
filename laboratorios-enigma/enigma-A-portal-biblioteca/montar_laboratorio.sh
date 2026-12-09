#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "El servicio de Docker no esta activo" >&2; exit 1; }

echo ">> Construyendo y levantando el laboratorio A (solo 127.0.0.1:8092)"
docker compose up -d --build

echo ">> Esperando a que el servicio responda"
for _ in $(seq 1 60); do
  curl -fs http://127.0.0.1:8092/salud >/dev/null 2>&1 && break
  sleep 1
done

echo ">> Salud:"
curl -s http://127.0.0.1:8092/salud; echo
echo ">> Puertos publicados (deben decir 127.0.0.1):"
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
echo
echo ">> Listo. Para apagar y borrar todo: docker compose down -v --rmi local"
