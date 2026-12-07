# ============================================================================
#  herramientas/nmap/Dockerfile  ·  Nmap en una imagen Debian (S18)
# ----------------------------------------------------------------------------
#  Nmap no tiene imagen oficial: se instala con apt sobre Debian estable.
#  Esta construccion SI necesita Internet (apt). Hazla en casa y lleva la
#  imagen al aula con "docker save" (ver README, Parte 0).
#  Los comentarios solo pueden ir en lineas propias que empiezan con #.
# ============================================================================
FROM debian:trixie
# --no-install-recommends: solo lo indispensable. Borramos las listas de apt
# para no inflar la imagen.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap \
 && rm -rf /var/lib/apt/lists/*
# Cualquier argumento del "docker compose run" se pasa directo a nmap.
ENTRYPOINT ["nmap"]
