#!/usr/bin/env bash
# ============================================================================
#  demo.sh  ·  Demostraciones de la clase S22
#  Uso:  ./demo.sh <demo>
# ----------------------------------------------------------------------------
#  USO DIDACTICO. El destino esta FIJO en 127.0.0.1:8096 (el laboratorio).
#  Todas las demos usan la API como la usaria un cliente normal.
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")"
BASE="http://127.0.0.1:8096"
GALLETAS="$(mktemp -t s22cookies.XXXXXX)"
trap 'rm -f "$GALLETAS"' EXIT

usar() {
  cat <<AYUDA
Uso: $0 <demo>

  bitacora     CWE-532: que queda registrado al iniciar sesion
  caida        CWE-248/754: una peticion sin canales y que le pasa al proceso
  xss          CWE-79: el panel con una etiqueta HTML en el aviso
  csrf         CWE-352: cerrar un ticket con la sola cookie
  arranque     el campo 'arranque' de /salud: delata un reinicio
  pruebas      las 10 pruebas de tabla, con su registro
  todo         bitacora + xss + csrf (sin tumbar el servicio)

La API debe estar en marcha: ./montar_laboratorio.sh [inseguro|seguro]
AYUDA
}

vivo() {
  curl -fs "$BASE/salud" >/dev/null 2>&1 || {
    echo "La API no responde en $BASE. Levantala con ./montar_laboratorio.sh" >&2
    exit 1
  }
}

sesion() {
  curl -s -c "$GALLETAS" -X POST "$BASE/api/sesion" \
    -H 'Content-Type: application/json' \
    -d '{"usuario":"mesa.control","clave":"Ventanilla-04","curp":"RORY940312MNTMRS08"}'
}

modo() { curl -s "$BASE/salud"; echo; }

case "${1:-}" in
  bitacora)
    vivo; echo "-- modo: $(modo)"
    echo "-- se inicia sesion enviando clave y CURP en el cuerpo:"
    sesion; echo
    echo "-- y despues se consulta la lista de tickets, ya con la cookie:"
    curl -s -b "$GALLETAS" "$BASE/api/tickets" >/dev/null; echo "   (hecho)"
    echo
    echo "-- ultimas lineas de la bitacora del contenedor:"
    docker compose logs --tail 6 api 2>&1 | grep -v 'Container '
    echo
    echo "-- en MODO=inseguro apareceran la clave, la CURP y la cookie completa."
    echo "-- en MODO=seguro solo metodo, ruta, bytes y los 6 primeros de la cookie."
    ;;

  caida)
    vivo
    echo "-- modo y hora de arranque ANTES:"; modo
    sesion >/dev/null
    echo
    echo "-- se pide notificar SIN canales (lista vacia). Es una peticion valida"
    echo "   de JSON: el cliente simplemente no mando ningun canal."
    curl -s -b "$GALLETAS" -X POST "$BASE/api/tickets/9001/notificar" \
      -H 'Content-Type: application/json' -d '{"canales":[]}'; echo
    echo
    echo "-- esperando 6 s y volviendo a preguntar por la salud:"
    sleep 6
    echo "-- estado del contenedor:"
    docker compose ps --format "table {{.Service}}\t{{.Status}}" 2>&1 | grep -v 'Container '
    echo "-- salud y hora de arranque DESPUES:"; modo
    echo
    echo "-- en MODO=inseguro la hora de 'arranque' CAMBIO: el proceso murio y"
    echo "   Docker lo levanto de nuevo. Las sesiones y los tickets se perdieron."
    echo "-- en MODO=seguro la peticion se rechaza con 400 y nada se cae."
    ;;

  xss)
    vivo; echo "-- modo: $(modo)"
    echo "-- panel con un aviso que trae una etiqueta HTML:"
    curl -s "$BASE/panel?mensaje=%3Cb%3Eaviso%3C%2Fb%3E" | grep -i 'Aviso:'
    echo
    echo "-- en MODO=inseguro sale <b>aviso</b> (el navegador lo interpreta)."
    echo "-- en MODO=seguro sale &lt;b&gt;aviso&lt;/b&gt; (el navegador lo muestra como texto)."
    ;;

  csrf)
    vivo; echo "-- modo: $(modo)"
    sesion >/dev/null
    echo "-- atributos de la cookie de sesion:"
    grep -i sesion "$GALLETAS" | sed 's/\t/  |  /g' || true
    echo
    echo "-- se cierra el ticket 9001 con la SOLA cookie, sin token anti-CSRF:"
    curl -s -b "$GALLETAS" -X POST "$BASE/api/tickets/9001/cerrar"; echo
    echo
    echo "-- en MODO=inseguro responde 200 y lo cierra: eso es CWE-352."
    echo "-- en MODO=seguro responde 403 y pide la cabecera X-Token-CSRF."
    ;;

  arranque)
    vivo
    echo "-- el campo 'arranque' no cambia mientras el proceso siga vivo:"
    modo; sleep 2; modo
    echo "-- si cambia entre dos consultas, hubo un reinicio."
    ;;

  pruebas)
    echo "== las 10 pruebas =="
    docker compose run --rm --no-deps --entrypoint "" api true >/dev/null 2>&1 || true
    docker build -q -t lab-s22-pruebas ./api >/dev/null && \
      echo "la imagen se construyo, asi que 'go test' paso dentro de la construccion"
    cd api && go test -count=1 -v . 2>&1 | grep -E '^(--- |ok|FAIL|PASS)'
    ;;

  todo)
    "$0" bitacora; echo; echo "================================"; echo
    "$0" xss; echo; echo "================================"; echo
    "$0" csrf
    ;;

  *) usar; exit 2 ;;
esac
