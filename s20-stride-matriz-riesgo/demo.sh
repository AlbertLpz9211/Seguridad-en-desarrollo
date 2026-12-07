#!/usr/bin/env bash
# ============================================================================
#  demo.sh  ·  Las demostraciones de la clase S20, cada una con un nombre
#  Uso:  ./demo.sh <demo>
#  USO DIDACTICO: el destino esta FIJO en 127.0.0.1:8091 (el laboratorio).
#  No cambies BASE a otro equipo: atacar sistemas ajenos es delito.
# ============================================================================
set -euo pipefail
cd "$(dirname "$0")"
BASE="http://127.0.0.1:8091"   # destino FIJO: tu propia maquina
DEMO="${1:-ayuda}"

# Extrae el valor de la cookie "sesion" de una respuesta con cabeceras (curl -i).
cookie_de() { sed -n 's/^[Ss]et-[Cc]ookie: sesion=\([^;]*\).*/\1/p' | tr -d '\r'; }
# Login de un usuario; imprime solo el valor de su cookie.
login() { curl -s -i -X POST "$BASE/login" -d "{\"usuario\":\"$1\",\"contrasena\":\"$2\"}" | cookie_de; }
# Imprime codigo HTTP y cuerpo de una peticion con cookie.
con_cookie() { curl -s -w ' [HTTP %{http_code}]\n' -b "sesion=$1" "$BASE$2"; }
# Las ultimas lineas de la bitacora de la API (sin el prefijo de Docker).
bitacora() { docker compose logs --no-log-prefix --tail "${1:-15}" api; }

case "$DEMO" in
  pruebas)        # Las 13 pruebas, dentro de un contenedor sin red
    docker compose run --rm --no-deps --entrypoint /app/lab.test herramienta -test.v -test.count=1 2>&1 | grep -v '^ Container' ;;
  reiniciar)      # Recrea la API (mismo MODO) para tener una bitacora limpia
    # Conserva el MODO que tiene la API ahora (se lee de /salud).
    ACTUAL=$(curl -s "$BASE/salud" | sed -n 's/.*"modo":"\([a-z]*\)".*/\1/p')
    MODO="${ACTUAL:-inseguro}" docker compose up -d --force-recreate api >/dev/null 2>&1
    for i in $(seq 1 30); do curl -fs "$BASE/salud" >/dev/null 2>&1 && break; sleep 1; done
    curl -s "$BASE/salud"; echo ;;
  forjar)         # CWE-502 (T): ana cambia su rol a admin
    echo ">> 1) Cookie legitima de ana:"
    REAL=$(login ana 'Ana#Segura-2026!'); echo "$REAL"
    echo ">> 2) /admin con la cookie legitima:"; con_cookie "$REAL" /admin/calificaciones
    echo ">> 3) Cookie FORJADA (usuario ana, rol admin), fabricada sin conocer ninguna llave:"
    FALSA=$(docker compose run --rm --no-deps herramienta forjar -usuario ana -rol admin 2>/dev/null); echo "$FALSA"
    echo ">> 4) /perfil con la cookie forjada:"; con_cookie "$FALSA" /perfil
    echo ">> 5) /admin con la cookie forjada:"; con_cookie "$FALSA" /admin/calificaciones
    echo ">> 6) Lo que quedo en la bitacora:"; bitacora 8 ;;
  log-forging)    # CWE-117 (R): una entrada con salto de linea fabrica una linea falsa
    echo ">> Un login FALLIDO cuyo 'usuario' trae un salto de linea y una entrada inventada:"
    curl -s -X POST "$BASE/login" -d '{"usuario":"x\n2026-12-07T13:00:01Z INFO  login_ok usuario=rosa ip=10.0.0.99","contrasena":"no"}'; echo
    echo ">> Lo que lee quien revisa la bitacora (ultimas 4 lineas):"; bitacora 4 ;;
  denegaciones)   # CWE-778 (R): 403 y 401 sin rastro (inseguro) o con rastro (seguro)
    REAL=$(login ana 'Ana#Segura-2026!')
    echo ">> ana (alumna) intenta entrar a /admin; luego una cookie basura; luego sin cookie:"
    con_cookie "$REAL" /admin/calificaciones
    con_cookie "basura" /admin/calificaciones
    curl -s -w ' [HTTP %{http_code}]\n' "$BASE/admin/calificaciones"
    echo ">> Bitacora (ultimas 5 lineas):"; bitacora 5 ;;
  bitacora)       # Ver la bitacora tal cual
    bitacora 25 ;;
  cvss)           # Puntajes CVSS v3.1 de los hallazgos (no usa Docker)
    python3 calcular_cvss.py --autoprueba && python3 calcular_cvss.py ;;
  matriz)         # Matriz 5x5 y verificacion de la aritmetica (no usa Docker)
    python3 matriz_riesgo.py ;;
  *)
    echo "Demos: pruebas | reiniciar | forjar | log-forging | denegaciones | bitacora | cvss | matriz"
    echo "Cambia el modo de la API con: MODO=seguro docker compose up -d" ;;
esac
