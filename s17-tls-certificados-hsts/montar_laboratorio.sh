#!/usr/bin/env bash
# ============================================================================
#  montar_laboratorio.sh  ·  Atajo: enciende y verifica el laboratorio S17
#  Uso:  ./montar_laboratorio.sh [inseguro|seguro]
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

echo ">> Levantando api e intermediario en MODO=$MODO (solo 127.0.0.1)"
# La construccion corre las pruebas y fabrica los certificados.
MODO="$MODO" docker compose up -d --build

echo ">> Esperando a que la API responda por HTTPS"
for i in $(seq 1 30); do
  # -k aqui SOLO para la sonda de salud desde tu maquina (que aun no confia en
  # la CA del laboratorio). En la clase veremos por que -k es justo CWE-295.
  curl -fsk https://127.0.0.1:8443/salud >/dev/null 2>&1 && break
  sleep 1
done
echo ">> Salud:"; curl -sk https://127.0.0.1:8443/salud; echo
echo ">> Verificacion de aislamiento (la API en 127.0.0.1; el intermediario SIN puertos):"
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
echo
echo ">> Listo. Demos: ./demo.sh  ·  Limpieza: docker compose down --rmi local"
