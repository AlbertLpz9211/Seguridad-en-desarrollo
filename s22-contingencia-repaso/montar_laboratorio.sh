#!/usr/bin/env bash
# ============================================================================
#  montar_laboratorio.sh  ·  Enciende y verifica el laboratorio S22
#  Uso:  ./montar_laboratorio.sh [inseguro|seguro]
#  USO DIDACTICO: todo queda en 127.0.0.1:8096 y en la red privada de Docker.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
MODO="${1:-inseguro}"
if [[ "$MODO" != "inseguro" && "$MODO" != "seguro" ]]; then
  echo "Uso: $0 [inseguro|seguro]" >&2; exit 1
fi
command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "El daemon de Docker no esta activo" >&2; exit 1; }

echo ">> Levantando la mesa de ayuda en MODO=$MODO (solo 127.0.0.1:8096)"
# La construccion corre 'go test': si una prueba falla, no hay imagen.
MODO="$MODO" docker compose up -d --build

echo ">> Esperando a que la API responda"
for _ in $(seq 1 30); do
  curl -fs http://127.0.0.1:8096/salud >/dev/null 2>&1 && break
  sleep 1
done
echo ">> Salud:"; curl -s http://127.0.0.1:8096/salud; echo
echo ">> Verificacion de aislamiento (el puerto debe aparecer SOLO como 127.0.0.1):"
docker compose ps --format "table {{.Service}}\t{{.Ports}}\t{{.Status}}"
echo
echo ">> Listo."
echo "   Demos:     ./demo.sh <nombre>   (./demo.sh sin argumentos lista las demos)"
echo "   Simulacro: ./simulacro.sh"
echo "   Limpieza:  docker compose down --rmi local"
