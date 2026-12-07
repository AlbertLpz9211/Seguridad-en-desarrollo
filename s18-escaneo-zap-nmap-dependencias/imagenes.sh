#!/usr/bin/env bash
# ============================================================================
#  imagenes.sh  ·  Lleva las imagenes del laboratorio al aula (sin red)
#  Uso:  ./imagenes.sh construir (en casa, CON red: construye las 4 imagenes y baja ZAP)
#        ./imagenes.sh guardar   (en casa: un .tar por imagen)
#        ./imagenes.sh cargar    (en el aula, SIN red: las carga en Docker)
#  Despues:  ./montar_laboratorio.sh inseguro --sin-construir
#  OJO: un .tar guarda la ARQUITECTURA con que se construyo (arm64 o amd64).
#  Construye y guarda en una maquina de la misma arquitectura que la del aula.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
IMAGENES=(
  lab-s18-api-inseguro
  lab-s18-api-seguro
  lab-s18-nmap
  lab-s18-sca
  ghcr.io/zaproxy/zaproxy:stable
)
case "${1:-ayuda}" in
  construir)
    # Con los tres perfiles activos, compose construye api-inseguro, api-seguro, nmap y sca.
    COMPOSE_PROFILES=inseguro,seguro,herramientas docker compose build
    COMPOSE_PROFILES=herramientas docker compose pull zap ;;
  guardar)
    mkdir -p imagenes
    for img in "${IMAGENES[@]}"; do
      docker image inspect "$img" >/dev/null 2>&1 || { echo "Falta la imagen $img: construyela (README 0.4)" >&2; exit 1; }
      archivo="imagenes/$(echo "$img" | tr '/:' '__').tar"
      docker save -o "$archivo" "$img"
      echo "$(du -h "$archivo" | cut -f1)  $archivo"
    done ;;
  cargar)
    for archivo in imagenes/*.tar; do docker load -i "$archivo"; done ;;
  *) echo "Uso: $0 construir|guardar|cargar" >&2; exit 1 ;;
esac
