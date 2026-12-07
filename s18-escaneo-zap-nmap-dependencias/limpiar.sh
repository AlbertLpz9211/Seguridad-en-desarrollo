#!/usr/bin/env bash
# ============================================================================
#  limpiar.sh  ·  Apaga el laboratorio S18 y borra sus imagenes locales
#  Equivale a "docker compose down --rmi local" con TODOS los perfiles activos
#  (inseguro, seguro y herramientas); sin los perfiles, compose no ve esos
#  servicios y no los borra.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
COMPOSE_PROFILES=inseguro,seguro,herramientas docker compose down --rmi local --remove-orphans
echo ">> La imagen oficial de ZAP no se borra con --rmi local. Si quieres liberar espacio:"
echo "   docker rmi ghcr.io/zaproxy/zaproxy:stable"
