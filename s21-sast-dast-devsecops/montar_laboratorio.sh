#!/usr/bin/env bash
# ============================================================================
#  montar_laboratorio.sh  ·  Enciende y verifica el laboratorio S21
#  Uso:  ./montar_laboratorio.sh [inseguro|seguro]
#  USO DIDACTICO: todo queda en 127.0.0.1:8095 y en la red privada de Docker.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
MODO="${1:-inseguro}"
if [[ "$MODO" != "inseguro" && "$MODO" != "seguro" ]]; then
  echo "Uso: $0 [inseguro|seguro]" >&2; exit 1
fi
command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "El daemon de Docker no esta activo" >&2; exit 1; }

mkdir -p informes

echo ">> Levantando la API en MODO=$MODO (solo 127.0.0.1:8095)"
# La construccion corre 'go test ./...': si una prueba falla, no hay imagen.
MODO="$MODO" docker compose up -d --build api

echo ">> Esperando a que la API responda"
for _ in $(seq 1 30); do
  curl -fs http://127.0.0.1:8095/salud >/dev/null 2>&1 && break
  sleep 1
done
echo ">> Salud:"; curl -s http://127.0.0.1:8095/salud; echo
echo ">> Verificacion de aislamiento (el puerto debe aparecer SOLO como 127.0.0.1):"
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
echo
echo ">> Construyendo la caja de herramientas de SAST (solo la primera vez)"
docker compose build sast >/dev/null
echo ">> Herramientas listas:"
docker compose run --rm --no-deps sast 'staticcheck -version; govulncheck -version | head -1' 2>/dev/null | grep -v Container || true
echo
echo ">> Listo."
echo "   Tuberia:   ./tuberia.sh inseguro   ·   ./tuberia.sh seguro"
echo "   Demos:     ./demo.sh <nombre>      (./demo.sh sin argumentos lista las demos)"
echo "   Limpieza:  docker compose down --rmi local"
