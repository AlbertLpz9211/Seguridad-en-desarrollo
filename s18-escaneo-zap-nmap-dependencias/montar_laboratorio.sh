#!/usr/bin/env bash
# ============================================================================
#  montar_laboratorio.sh  ·  Enciende y verifica el laboratorio S18
#  Uso:  ./montar_laboratorio.sh [inseguro|seguro] [--sin-construir]
#    --sin-construir  no construye: usa las imagenes que ya existen (para el
#                     aula sin red, despues de "docker load"; ver README 0.4)
# ============================================================================
# Modo estricto: si algo falla, el guion se DETIENE.
set -euo pipefail
cd "$(dirname "$0")"
MODO="${1:-inseguro}"
CONSTRUIR="--build"; [[ "${2:-}" == "--sin-construir" ]] && CONSTRUIR="--no-build"
if [[ "$MODO" != "inseguro" && "$MODO" != "seguro" ]]; then
  echo "Uso: $0 [inseguro|seguro] [--sin-construir]" >&2; exit 1
fi
command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "El daemon de Docker no esta activo" >&2; exit 1; }
command -v curl >/dev/null || { echo "Falta curl" >&2; exit 1; }

# Un solo objetivo a la vez: apagamos el otro modo (si estaba encendido).
OTRO="seguro"; [[ "$MODO" == "seguro" ]] && OTRO="inseguro"
COMPOSE_PROFILES="$OTRO" docker compose rm -sf "api-$OTRO" >/dev/null 2>&1 || true

echo ">> Levantando la API en MODO=$MODO (solo 127.0.0.1:8089)"
# La construccion corre las pruebas (go test) dentro del Dockerfile.
COMPOSE_PROFILES="$MODO" docker compose up -d "$CONSTRUIR" "api-$MODO"

echo ">> Esperando a que la API responda"
for i in $(seq 1 30); do
  curl -fs http://127.0.0.1:8089/salud >/dev/null 2>&1 && break
  sleep 1
done
echo ">> Salud:"; curl -s http://127.0.0.1:8089/salud
echo ">> Verificacion de aislamiento (debe decir 127.0.0.1 y NO publicar el 9090):"
COMPOSE_PROFILES="$MODO" docker compose ps --format "table {{.Service}}\t{{.Ports}}"
if COMPOSE_PROFILES="$MODO" docker compose ps --format '{{.Ports}}' | grep -q '0\.0\.0\.0'; then
  echo "PELIGRO: un puerto quedo publicado en 0.0.0.0. Ejecuta ./limpiar.sh" >&2; exit 1
fi
if curl -s -m 2 http://127.0.0.1:9090/ >/dev/null 2>&1; then
  echo "PELIGRO: el panel de depuracion (9090) responde desde tu maquina" >&2; exit 1
fi
echo ">> El 9090 NO responde desde tu maquina: correcto (solo existe en la red privada)."
echo
echo ">> Listo. Demos: ./demo.sh  ·  Limpieza: ./limpiar.sh"
