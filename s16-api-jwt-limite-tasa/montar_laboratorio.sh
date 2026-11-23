#!/usr/bin/env bash
# ============================================================================
#  montar_laboratorio.sh  ·  Atajo: enciende y verifica el laboratorio S16
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
#  Uso:  ./montar_laboratorio.sh [inseguro|seguro]
#  En bash, # es comentario. La primera linea (#!/usr/bin/env bash) dice con
#  que programa ejecutar este guion.
# ============================================================================

# 'set -euo pipefail' es el "modo estricto": si algo falla, el guion se DETIENE
# en vez de seguir a ciegas (e=error, u=variable no definida, pipefail=tuberia).
set -euo pipefail
# Nos movemos a la carpeta donde vive este script, pase lo que pase.
cd "$(dirname "$0")"

# Primer argumento ($1); si no se da, por defecto "inseguro".
MODO="${1:-inseguro}"
# Validamos que el modo sea uno de los dos permitidos.
if [[ "$MODO" != "inseguro" && "$MODO" != "seguro" ]]; then
  echo "Uso: $0 [inseguro|seguro]" >&2; exit 1   # >&2 = escribir en el canal de error
fi

echo ">> Requisitos"
# 'command -v docker' comprueba que Docker exista; si no, abortamos.
command -v docker >/dev/null || { echo "Falta Docker" >&2; exit 1; }
# 'docker info' comprueba que el daemon (el motor de Docker) este encendido.
docker info >/dev/null 2>&1 || { echo "El daemon de Docker no esta activo" >&2; exit 1; }

echo ">> Levantando en MODO=$MODO (solo 127.0.0.1)"
# Pasamos MODO al compose; --build reconstruye la imagen; -d = en segundo plano.
# OJO: la construccion corre las pruebas (go test); si fallan, no hay imagen.
MODO="$MODO" docker compose up -d --build

echo ">> Esperando a que la API responda"
# Preguntamos a /salud hasta 30 veces (1 s cada vez) hasta que conteste.
for i in $(seq 1 30); do
  if curl -fs http://127.0.0.1:8086/salud >/dev/null 2>&1; then break; fi
  sleep 1
done

echo ">> Salud:"
curl -s http://127.0.0.1:8086/salud; echo
echo ">> Verificacion de aislamiento (debe decir 127.0.0.1):"
# Mostramos los puertos publicados; deben empezar con 127.0.0.1.
docker compose ps --format "table {{.Service}}\t{{.Ports}}"
echo
echo ">> Listo. Para limpiar:  docker compose down --rmi local"
