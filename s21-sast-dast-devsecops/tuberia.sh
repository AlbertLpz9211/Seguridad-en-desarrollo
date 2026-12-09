#!/usr/bin/env bash
# ============================================================================
#  tuberia.sh  ·  La tuberia de CI del laboratorio S21 (DevSecOps)
#  Uso:  ./tuberia.sh [inseguro|seguro|todo]
# ----------------------------------------------------------------------------
#  Siete etapas, en el mismo orden en que las correria un servidor de CI.
#  La regla del laboratorio: si una etapa de seguridad falla, la tuberia se
#  DETIENE y no se publica nada. Eso es "shift left": el defecto se para en
#  la maquina del desarrollador, no en produccion.
#
#  Codigo de salida: 0 si la tuberia pasa, 1 si se rompe.
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")"

OBJETIVO="${1:-todo}"
case "$OBJETIVO" in
  inseguro|seguro|todo) ;;
  *) echo "Uso: $0 [inseguro|seguro|todo]" >&2; exit 2 ;;
esac

command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 2; }
docker info >/dev/null 2>&1 || { echo "El daemon de Docker no esta activo" >&2; exit 2; }

mkdir -p informes

# Cuenta de etapas, para el resumen final.
PASADAS=0
FALLIDAS=0
ROTAS=""

# correr <nombre> <se-espera-que-pase: si|no> <comando...>
correr() {
  local nombre="$1" espera="$2"; shift 2
  echo
  echo "────────────────────────────────────────────────────────────────"
  echo "  ETAPA: $nombre"
  echo "────────────────────────────────────────────────────────────────"
  docker compose run --rm --no-deps sast "$*"
  local salida=$?
  if [[ "$salida" -eq 0 ]]; then
    echo "  >> $nombre: SIN HALLAZGOS (salida 0)"
    if [[ "$espera" == "si" ]]; then PASADAS=$((PASADAS+1)); else
      PASADAS=$((PASADAS+1)); echo "  >> OJO: se esperaban hallazgos y no hubo"; fi
  else
    echo "  >> $nombre: HALLAZGOS (salida $salida)"
    FALLIDAS=$((FALLIDAS+1)); ROTAS="$ROTAS $nombre"
  fi
  return 0
}

echo "================================================================"
echo "  TUBERIA DEVSECOPS · Laboratorio S21 · objetivo: $OBJETIVO"
echo "================================================================"

# ---- Etapa 1: formato ------------------------------------------------------
correr "1. gofmt (formato)" si 'test -z "$(gofmt -l .)" || { gofmt -l .; exit 1; }'

# ---- Etapa 2: go vet -------------------------------------------------------
correr "2. go vet (correccion basica)" si 'go vet ./...'

# ---- Etapa 3: staticcheck --------------------------------------------------
correr "3. staticcheck (malas practicas)" si 'staticcheck ./...'

# ---- Etapa 4: pruebas ------------------------------------------------------
correr "4. go test (pruebas unitarias)" si 'go test -count=1 ./...'

# ---- Etapa 5: SAST con gosec ----------------------------------------------
if [[ "$OBJETIVO" == "seguro" || "$OBJETIVO" == "todo" ]]; then
  correr "5a. gosec sobre seguro/ (SAST)" si \
    'gosec -quiet -fmt=json -out=/informes/gosec-seguro.json -stdout ./seguro/...'
fi
if [[ "$OBJETIVO" == "inseguro" || "$OBJETIVO" == "todo" ]]; then
  correr "5b. gosec sobre inseguro/ (SAST)" no \
    'gosec -quiet -fmt=json -out=/informes/gosec-inseguro.json -stdout ./inseguro/...'
fi

# ---- Etapa 6: dependencias -------------------------------------------------
correr "6. govulncheck (dependencias)" si 'govulncheck ./...'

# ---- Resumen ---------------------------------------------------------------
echo
echo "================================================================"
echo "  RESUMEN DE LA TUBERIA"
echo "================================================================"
echo "  Etapas sin hallazgos: $PASADAS"
echo "  Etapas con hallazgos: $FALLIDAS"
if [[ "$FALLIDAS" -gt 0 ]]; then
  echo "  Etapas que rompen la tuberia:$ROTAS"
  echo
  echo "  RESULTADO: TUBERIA ROTA. No se publica nada."
  echo "  Informes JSON en ./informes/"
  exit 1
fi
echo
echo "  RESULTADO: TUBERIA VERDE. El artefacto se puede publicar."
echo "  Informes JSON en ./informes/"
exit 0
