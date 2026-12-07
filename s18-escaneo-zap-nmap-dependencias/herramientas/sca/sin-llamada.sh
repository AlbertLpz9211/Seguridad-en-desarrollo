#!/bin/sh
# ============================================================================
#  sin-llamada.sh  ·  "Presente en go.mod" NO es lo mismo que "alcanzable"
#  Hace una COPIA del proyecto inseguro, le quita la UNICA llamada a
#  yaml.Unmarshal (deja la dependencia importada y fijada en v2.2.2) y corre
#  las herramientas. Corre dentro del contenedor "sca"; la copia vive en
#  /tmp y se destruye con el contenedor.
# ============================================================================
set -eu
cp -r /fuente/inseguro /tmp/sin-llamada
cd /tmp/sin-llamada
# Reemplazamos la llamada por "sin error" y conservamos el import con un
# uso que NO ejecuta codigo vulnerable (solo nombra un tipo).
sed -i 's/yaml.Unmarshal(datos, &doc)/error(nil)/' main.go
printf '\nvar _ = yaml.MapSlice{}\n' >> main.go
grep -n -E 'yaml\.(Unmarshal|MapSlice)|error\(nil\)' main.go
echo
echo ">> govulncheck (alcanzabilidad: llama tu codigo a la funcion vulnerable?)"
govulncheck -db file:///vulndb ./... || true
echo
echo ">> osv-scanner clasico (--no-call-analysis=go): solo coincidencia modulo + version"
osv-scanner scan source --offline --no-call-analysis=go -L go.mod 2>&1 | grep -E 'Total|GO-20' || true
echo
echo ">> osv-scanner con analisis de llamadas (lo normal en la v2): oculta lo no alcanzable"
osv-scanner scan source --offline -L go.mod 2>&1 | grep -E 'Total|GO-20' || true
