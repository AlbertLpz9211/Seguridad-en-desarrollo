#!/usr/bin/env bash
# ============================================================================
#  demo.sh  ·  Demostraciones de la clase S21
#  Uso:  ./demo.sh <demo>
# ----------------------------------------------------------------------------
#  USO DIDACTICO. El destino esta FIJO en 127.0.0.1:8095 (el laboratorio) y
#  ninguna demo ataca nada: todas son analisis estatico, pruebas de tabla o
#  consultas normales a la propia API.
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")"
BASE="http://127.0.0.1:8095"

usar() {
  cat <<AYUDA
Uso: $0 <demo>

  sast-inseguro   gosec sobre el paquete inseguro/  (debe dar 6 hallazgos)
  sast-seguro     gosec sobre el paquete seguro/    (debe dar 0 hallazgos)
  comparar        las dos anteriores, una tras otra, con sus codigos de salida
  hashes          CWE-327: el mismo MD5 para la misma clave, en la API en marcha
  aleatorio       CWE-330: cuantos codigos distintos salen en varias llamadas
  respaldo        CWE-78: que comando arma cada motor con la misma etiqueta
  sello           CWE-327: longitud del sello segun el modo
  pruebas         las 15 pruebas de tabla, con su registro
  tuberia         la tuberia completa en los dos objetivos
  dast            ZAP en modo linea base contra la API en marcha

La API debe estar en marcha: ./montar_laboratorio.sh [inseguro|seguro]
AYUDA
}

vivo() {
  curl -fs "$BASE/salud" >/dev/null 2>&1 || {
    echo "La API no responde en $BASE. Levantala con ./montar_laboratorio.sh" >&2
    exit 1
  }
  echo "-- modo actual de la API: $(curl -s "$BASE/salud")"
  echo
}

case "${1:-}" in
  sast-inseguro)
    echo "== gosec sobre inseguro/ =="
    docker compose run --rm --no-deps sast 'gosec -quiet ./inseguro/...' 2>&1 | grep -v 'Container '
    ;;

  sast-seguro)
    echo "== gosec sobre seguro/ (sin salida = sin hallazgos) =="
    docker compose run --rm --no-deps sast 'gosec -quiet ./seguro/... ; echo "codigo de salida: $?"' 2>&1 | grep -v 'Container '
    ;;

  comparar)
    echo "== inseguro/ =="
    docker compose run --rm --no-deps sast 'gosec -quiet ./inseguro/... >/dev/null 2>&1; echo "codigo de salida: $?"' 2>&1 | grep -v 'Container '
    echo "== seguro/ =="
    docker compose run --rm --no-deps sast 'gosec -quiet ./seguro/... >/dev/null 2>&1; echo "codigo de salida: $?"' 2>&1 | grep -v 'Container '
    echo
    echo "1 = la tuberia se rompe · 0 = la tuberia sigue"
    ;;

  hashes)
    vivo
    echo "-- dos cuentas DISTINTAS con la MISMA clave:"
    curl -s -X POST "$BASE/api/registro" -H 'Content-Type: application/json' \
      -d '{"usuario":"ana.ramirez","clave":"Primavera2026!"}'; echo
    curl -s -X POST "$BASE/api/registro" -H 'Content-Type: application/json' \
      -d '{"usuario":"luis.mendoza","clave":"Primavera2026!"}'; echo
    echo
    echo "-- en MODO=inseguro los dos 'hash' son identicos (MD5 sin sal)."
    echo "-- en MODO=seguro son distintos (PBKDF2 con sal por cuenta)."
    ;;

  aleatorio)
    vivo
    echo "-- seis codigos de recuperacion seguidos:"
    for _ in 1 2 3 4 5 6; do
      curl -s -X POST "$BASE/api/recuperacion" -H 'Content-Type: application/json' \
        -d '{"usuario":"ana.ramirez"}'; echo
    done
    echo
    echo "-- en MODO=inseguro se repiten dentro del mismo segundo (semilla = hora)."
    echo "-- en MODO=seguro son 64 caracteres hex, siempre distintos."
    ;;

  respaldo)
    vivo
    echo "-- etiqueta valida:"
    curl -s -X POST "$BASE/api/respaldo" -H 'Content-Type: application/json' \
      -d '{"etiqueta":"becas-2026"}'; echo
    echo
    echo "-- etiqueta con un metacaracter de shell:"
    curl -s -X POST "$BASE/api/respaldo" -H 'Content-Type: application/json' \
      -d '{"etiqueta":"becas;otra"}'; echo
    echo
    echo "-- fijate en el campo 'comando': el inseguro arma una cadena para 'sh -c'"
    echo "   con la etiqueta dentro; el seguro ni usa interprete y rechaza la etiqueta."
    ;;

  sello)
    vivo
    curl -s "$BASE/api/sello?texto=Constancia%20de%20beca%202026"; echo
    echo
    echo "-- sha1 = 40 caracteres hex (roto desde 2017) · sha256 = 64"
    ;;

  pruebas)
    echo "== las 15 pruebas, con su registro =="
    docker compose run --rm --no-deps sast 'go test -count=1 -v ./... 2>&1 | grep -E "^(=== RUN|--- |ok|FAIL|PASS)|main_test.go:"' 2>&1 | grep -v 'Container '
    ;;

  tuberia)
    echo "== objetivo seguro =="
    ./tuberia.sh seguro; echo "codigo de salida: $?"
    echo
    echo "== objetivo inseguro =="
    ./tuberia.sh inseguro; echo "codigo de salida: $?"
    ;;

  dast)
    vivo
    echo "== ZAP en modo linea base contra $BASE =="
    echo "-- ZAP corre DENTRO de la red del contenedor api, asi que su destino"
    echo "   es http://127.0.0.1:8080 (la API vista desde dentro)."
    mkdir -p informes
    docker compose run --rm dast \
      zap-baseline.py -t http://127.0.0.1:8080/salud -I -r zap-s21.html 2>&1 \
      | grep -v 'Container ' | tail -40
    echo
    echo "-- informe HTML: ./informes/zap-s21.html"
    ;;

  *) usar; exit 2 ;;
esac
