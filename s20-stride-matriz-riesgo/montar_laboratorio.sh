#!/usr/bin/env bash
# ============================================================================
#  montar_laboratorio.sh  ·  Atajo: enciende y verifica el laboratorio S20
#  Uso:  ./montar_laboratorio.sh [inseguro|seguro]
#  USO DIDACTICO: todo queda en 127.0.0.1:8091 y en la red privada de Docker.
# ============================================================================
# Modo estricto: si algo falla, el guion se DETIENE.
set -euo pipefail
cd "$(dirname "$0")"
MODO="${1:-inseguro}"
if [[ "$MODO" != "inseguro" && "$MODO" != "seguro" ]]; then
  echo "Uso: $0 [inseguro|seguro]" >&2; exit 1
fi
command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "El daemon de Docker no esta activo" >&2; exit 1; }

echo ">> Levantando la API en MODO=$MODO (solo 127.0.0.1:8091)"
# La construccion corre 'go test': si una prueba falla, no hay imagen.
MODO="$MODO" docker compose up -d --build

echo ">> Esperando a que la API responda"
for i in $(seq 1 30); do
  curl -fs http://127.0.0.1:8091/salud >/dev/null 2>&1 && break
  sleep 1
done
echo ">> Salud:"; curl -s http://127.0.0.1:8091/salud
echo ">> Verificacion de aislamiento (el puerto debe aparecer SOLO como 127.0.0.1):"
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
echo
echo ">> Listo. Demos: ./demo.sh  ·  Limpieza: docker compose down --rmi local"
