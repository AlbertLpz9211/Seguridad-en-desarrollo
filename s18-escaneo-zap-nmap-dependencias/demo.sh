#!/usr/bin/env bash
# ============================================================================
#  demo.sh  ·  Las demostraciones de la clase S18, cada una con un nombre
#  Uso:  ./demo.sh <demo> [inseguro|seguro]
#  Las herramientas corren en la red PRIVADA "escaneo" de Docker (sin salida a
#  Internet) y solo ven a la API. Lo demas va a 127.0.0.1:8089. NINGUNA demo
#  apunta a otro destino: el escaneo fuera del laboratorio es delito.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
DEMO="${1:-ayuda}"
MODO="${2:-inseguro}"
# Destino FIJO de las demos que se lanzan desde tu maquina.
API="http://127.0.0.1:8089"
# "docker compose run --rm --no-deps X" crea un contenedor de la herramienta,
# lo ejecuta y lo borra. --no-deps: no toca la API que ya esta encendida.
herramienta() { docker compose run --rm --no-deps -T "$@" 2>&1 | grep -v -E '^ ?Container |^SF[:-]'; }

# La API corriendo debe ser del modo pedido (o la demo mentiria).
verificar_modo() {
  local real; real="$(curl -s "$API/salud" || true)"
  if [[ "$real" != *"\"modo\":\"$MODO\""* ]]; then
    echo "La API que corre no esta en modo $MODO (salud: ${real:-sin respuesta})." >&2
    echo "Ejecuta primero: ./montar_laboratorio.sh $MODO" >&2; exit 1
  fi
}

# Resumen de las alertas de ZAP: nombre, riesgo y CWE (del reporte JSON).
resumen_zap() {
  local j=reportes/zap_reporte.json
  echo ">> Alertas de ZAP ($(grep -o '"@version": "[^"]*"' $j | cut -d'"' -f4)), una por linea: nombre | riesgo | CWE de ZAP | instancias"
  paste -d'|' \
    <(grep -E -o '"name": "([^"\\]|\\.)*"' $j | sed -E 's/.*"name": "(.*)"/\1/; s/\\"/"/g') \
    <(grep -E -o '"riskdesc": "[^"]*"' $j | cut -d'"' -f4) \
    <(grep -E -o '"cweid": "[^"]*"' $j | cut -d'"' -f4 | sed 's/^/CWE-/') \
    <(grep -E -o '"count": "[^"]*"' $j | cut -d'"' -f4) \
    | sed 's/|/ | /g'
  [[ -z "$(grep -E -o '"name": "' $j)" ]] && echo "(ZAP no reporto ninguna alerta)" || true
}

case "$DEMO" in
  cabeceras)     # CWE-16: lo que dice la API en sus cabeceras, a la vista
    verificar_modo
    echo ">> curl -si $API/salud"; curl -si "$API/salud" ;;
  errores)       # CWE-209: un id mal escrito
    verificar_modo
    echo ">> curl -si $API/alumnos/abc"; curl -si "$API/alumnos/abc"; echo ;;
  nmap)          # Descubrimiento: que esta expuesto en la red privada
    verificar_modo
    echo ">> 1) Puertos y servicios (1-10000) del objetivo \"api\""
    herramienta nmap -sV -p 1-10000 api
    echo; echo ">> 2) Que hay detras del 9090 (script http-title pidiendo /debug/pprof/)"
    herramienta nmap -sV -p 9090 --script http-title --script-args 'http-title.url=/debug/pprof/' api ;;
  zap)           # ZAP: contrato OpenAPI + un id mal escrito, analisis pasivo
    verificar_modo
    echo ">> ZAP: importa openapi.yaml, pide /alumnos/abc y analiza todo (pasivo)"
    herramienta zap zap.sh -cmd -autorun /zap/plan.yaml | grep -E "started|finished|generated|Automation plan"
    echo; resumen_zap
    echo; echo ">> Reportes completos en reportes/zap_reporte.html y reportes/zap_reporte.json" ;;
  dependencias)  # CWE-1395: govulncheck y osv-scanner sobre el codigo del modo pedido
    echo ">> govulncheck sobre /fuente/$MODO (alcanzabilidad por grafo de llamadas)"
    herramienta sca sh -c "cd /fuente/$MODO && grep yaml.v2 go.mod && govulncheck -db file:///vulndb ./...; echo \"codigo de salida de govulncheck: \$?\""
    echo; echo ">> osv-scanner sobre /fuente/$MODO/go.mod (base local, sin red)"
    herramienta sca sh -c "cd /fuente/$MODO && osv-scanner scan source --offline -L go.mod; echo \"codigo de salida de osv-scanner: \$?\"" | grep -v -E '^(Starting filesystem|End status)' ;;
  trazas)        # govulncheck con la ruta completa main -> funcion vulnerable
    herramienta sca sh -c "cd /fuente/$MODO && govulncheck -db file:///vulndb -show traces ./..." | sed -n 1,16p || true ;;
  alcanzable)    # presente en go.mod NO es lo mismo que alcanzable
    herramienta sca sin-llamada.sh || true ;;
  bomba)         # impacto real de CWE-1395: un YAML de menos de 1 KiB que cuesta ~1 s
    verificar_modo
    N=7; DOC='a: &a [x,x,x,x,x,x,x,x,x]'; PREV=a
    for ((i=1; i<N; i++)); do
      CUR=$(printf "\\x$(printf %x $((97+i)))")
      DOC+=$'\n'"$CUR: &$CUR [*$PREV,*$PREV,*$PREV,*$PREV,*$PREV,*$PREV,*$PREV,*$PREV,*$PREV]"; PREV=$CUR
    done
    echo ">> YAML de ${#DOC} bytes que se expande a 9^$((N-1)) = $((9**(N-1))) elementos"
    curl -s -o /dev/null -w ">> POST $API/importar -> HTTP %{http_code} en %{time_total} s\n" \
      -X POST --data-binary "$DOC" "$API/importar"
    curl -s -X POST --data-binary "$DOC" "$API/importar"; echo ;;
  *)
    echo "Demos: cabeceras | errores | nmap | zap | dependencias | trazas | alcanzable | bomba"
    echo "Ejemplo: ./demo.sh dependencias seguro   (tras ./montar_laboratorio.sh seguro)" ;;
esac
