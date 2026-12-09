#!/usr/bin/env bash
# ============================================================================
#  simulacro.sh  ·  Simulacro de incidente de la S22
#  Uso:  ./simulacro.sh
# ----------------------------------------------------------------------------
#  Recorre las seis fases del plan de contingencia (NIST SP 800-61r2) sobre el
#  laboratorio en MODO=inseguro, deteniendose en cada una para que el grupo
#  anote la evidencia en BITACORA_DE_INCIDENTE.md.
#
#  USO DIDACTICO: destino FIJO en 127.0.0.1:8096.
# ============================================================================
set -uo pipefail
cd "$(dirname "$0")"
BASE="http://127.0.0.1:8096"
GALLETAS="$(mktemp -t s22sim.XXXXXX)"
trap 'rm -f "$GALLETAS"' EXIT

pausa() {
  echo
  read -r -p "   [Enter para seguir a la fase siguiente] " _ || true
  echo
}

fase() {
  echo
  echo "════════════════════════════════════════════════════════════════"
  echo "  FASE $1 · $2"
  echo "════════════════════════════════════════════════════════════════"
}

curl -fs "$BASE/salud" >/dev/null 2>&1 || {
  echo "La API no responde en $BASE. Levantala con ./montar_laboratorio.sh inseguro" >&2
  exit 1
}

MODO_ACTUAL=$(curl -s "$BASE/salud" | sed -n 's/.*"modo":"\([^"]*\)".*/\1/p')
if [[ "$MODO_ACTUAL" != "inseguro" ]]; then
  echo "El simulacro necesita MODO=inseguro (ahora: $MODO_ACTUAL)." >&2
  echo "Ejecuta: ./montar_laboratorio.sh inseguro" >&2
  exit 1
fi

echo "================================================================"
echo "  SIMULACRO DE INCIDENTE · Laboratorio S22"
echo "  Servicio: mesa de ayuda · $BASE · MODO=inseguro"
echo "================================================================"
echo
echo "Ten abierto BITACORA_DE_INCIDENTE.md: cada fase pide un dato."

# ---- Fase 1 ----------------------------------------------------------------
fase 1 "PREPARACION · estado conocido bueno"
echo ">> Salud y hora de arranque de referencia:"
ANTES=$(curl -s "$BASE/salud")
echo "   $ANTES"
ARRANQUE_ANTES=$(echo "$ANTES" | sed -n 's/.*"arranque":"\([^"]*\)".*/\1/p')
echo
echo ">> Se abre una sesion de trabajo y se consultan los tickets:"
curl -s -c "$GALLETAS" -X POST "$BASE/api/sesion" -H 'Content-Type: application/json' \
  -d '{"usuario":"mesa.control","clave":"Ventanilla-04","curp":"RORY940312MNTMRS08"}' >/dev/null
curl -s -b "$GALLETAS" "$BASE/api/tickets" | head -c 200; echo
echo
echo "   ANOTA en la bitacora: hora de arranque de referencia = $ARRANQUE_ANTES"
pausa

# ---- Fase 2 ----------------------------------------------------------------
fase 2 "DETECCION · llega el reporte"
echo "Un usuario avisa: 'mande una notificacion y la mesa dejo de responder'."
echo
echo ">> La peticion que lo provoco (una lista de canales vacia):"
curl -s -b "$GALLETAS" -X POST "$BASE/api/tickets/9001/notificar" \
  -H 'Content-Type: application/json' -d '{"canales":[]}'; echo
echo
echo "   OJO: el servicio respondio 202 'encolada'. El cliente cree que todo"
echo "   salio bien. ANOTA eso: la respuesta NO refleja el estado real."
sleep 5
pausa

# ---- Fase 3 ----------------------------------------------------------------
fase 3 "ANALISIS · que paso exactamente"
echo ">> Estado del contenedor:"
docker compose ps --format "table {{.Service}}\t{{.Status}}" 2>&1 | grep -v 'Container '
echo
echo ">> Hora de arranque AHORA:"
DESPUES=$(curl -s "$BASE/salud")
echo "   $DESPUES"
ARRANQUE_DESPUES=$(echo "$DESPUES" | sed -n 's/.*"arranque":"\([^"]*\)".*/\1/p')
echo
if [[ "$ARRANQUE_ANTES" != "$ARRANQUE_DESPUES" ]]; then
  echo "   >> CAMBIO: $ARRANQUE_ANTES  ->  $ARRANQUE_DESPUES"
  echo "   >> El proceso MURIO y Docker lo levanto otra vez."
else
  echo "   >> No cambio: el proceso no se reinicio."
fi
echo
echo ">> El rastro en la bitacora (panico y nueva linea de arranque):"
docker compose logs api 2>&1 | grep -A 6 -i 'panic' | head -8 | grep -v 'Container '
echo
echo "   ANOTA: causa raiz, archivo y linea del panico."
pausa

# ---- Fase 4 ----------------------------------------------------------------
fase 4 "CONTENCION · que se pierde y que se filtro"
echo ">> La sesion de antes del reinicio, ¿sigue sirviendo?"
printf "   respuesta: "
curl -s -o /dev/null -w "HTTP %{http_code}\n" -b "$GALLETAS" "$BASE/api/tickets"
echo "   (401 = el estado en memoria se perdio: sesiones y tickets)"
echo
echo ">> Y mientras se atiende la caida, la bitacora sigue guardando esto:"
docker compose logs api 2>&1 | grep 'peticion metodo=POST ruta=/api/sesion' | tail -1 | grep -v 'Container '
echo
echo "   ANOTA: hay DOS incidentes, no uno. La caida (CWE-248/754) y la fuga"
echo "   de credenciales por la bitacora (CWE-532). El segundo no se nota."
pausa

# ---- Fase 5 ----------------------------------------------------------------
fase 5 "ERRADICACION Y RECUPERACION · se despliega la version corregida"
echo ">> Se levanta la mesa en MODO=seguro (es el 'parche' de este simulacro):"
./montar_laboratorio.sh seguro 2>&1 | grep -E '^>> (Salud|Listo)' -A 1 | head -4
echo
echo ">> La misma peticion que tumbo el servicio:"
curl -s -c "$GALLETAS" -X POST "$BASE/api/sesion" -H 'Content-Type: application/json' \
  -d '{"usuario":"mesa.control","clave":"Ventanilla-04","curp":"RORY940312MNTMRS08"}' >/dev/null
curl -s -b "$GALLETAS" -X POST "$BASE/api/tickets/9001/notificar" \
  -H 'Content-Type: application/json' -d '{"canales":[]}'; echo
echo
echo ">> Y la bitacora ya no lleva la clave ni la CURP:"
docker compose logs api 2>&1 | grep 'peticion metodo=POST ruta=/api/sesion' | tail -1 | grep -v 'Container '
echo
echo "   ANOTA: prueba de que el arreglo sirve (la peticion ahora da 400)."
pausa

# ---- Fase 6 ----------------------------------------------------------------
fase 6 "LECCIONES APRENDIDAS"
cat <<'CIERRE'
Preguntas para cerrar la bitacora:

  1. ¿Cuanto tiempo estuvo el servicio caido? ¿Como lo sabes?
  2. El cliente recibio 202 y el servicio murio. ¿Que prueba automatizada
     habria atrapado eso antes de desplegar?
  3. La bitacora guardo claves y CURP durante semanas. ¿A quien hay que
     notificar y en que plazo? (LFPDPPP, arts. 20 y 64)
  4. 'restart: unless-stopped' hizo que el servicio volviera solo.
     ¿Ayudo o escondio el problema?
  5. ¿Que etapa de la tuberia de la S21 habria detectado cada uno de los
     cuatro defectos de este laboratorio? ¿Y cual NO habria detectado ninguna?

Plantilla completa: PLAN_DE_CONTINGENCIA.md y BITACORA_DE_INCIDENTE.md
CIERRE
echo
echo "================================================================"
echo "  FIN DEL SIMULACRO"
echo "================================================================"
