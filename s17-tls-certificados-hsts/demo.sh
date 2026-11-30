#!/usr/bin/env bash
# ============================================================================
#  demo.sh  ·  Las demostraciones de la clase S17, cada una con un nombre
#  Uso:  ./demo.sh <demo> [inseguro|seguro]
#  Todas corren DENTRO de la red privada de Docker. Despues de cada una,
#  mira lo que "vio" el atacante con:  ./demo.sh atacante
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
DEMO="${1:-ayuda}"
MODO_CLIENTE="${2:-}"
# Si se da un segundo argumento, fija el modo del CLIENTE (-modo).
OPC=(); [[ -n "$MODO_CLIENTE" ]] && OPC=(-modo "$MODO_CLIENTE")
# "docker compose run --rm --no-deps cliente ..." crea un cliente, lo ejecuta y
# lo borra. --no-deps: NO reinicia la api (asi conserva el MODO con que se monto).
correr() { docker compose run --rm --no-deps cliente ${OPC[@]+"${OPC[@]}"} "$@"; }

case "$DEMO" in
  texto-claro)   # CWE-319: login por HTTP, pasando por el tunel del atacante
    correr -url http://api:8080/login -desvio intermediario:9080 ;;
  tunel-tls)     # Contraste: el MISMO tunel, pero sobre HTTPS legitimo
    correr -url https://api:8443/login -desvio intermediario:9444 -modo seguro ;;
  impostor)      # CWE-295: el atacante presenta un certificado FALSO
    correr -url https://api:8443/login -desvio intermediario:9443 ;;
  directo)       # Sin atacante: login HTTPS directo a la API
    correr -url https://api:8443/login ;;
  atacante)      # Lo que anoto el atacante (ultimas 25 lineas de su bitacora)
    docker compose logs --no-log-prefix --tail 25 intermediario ;;
  *)
    echo "Demos: texto-claro | tunel-tls | impostor | directo | atacante"
    echo "Ejemplo: ./demo.sh impostor seguro   (cliente en modo seguro)" ;;
esac
