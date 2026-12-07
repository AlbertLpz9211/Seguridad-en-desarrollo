# ============================================================================
#  herramientas/sca/Dockerfile  ·  Analisis de dependencias (S18)
#  govulncheck (oficial de Go) + osv-scanner (Google/OpenSSF) + una COPIA LOCAL
#  de las bases de vulnerabilidades, para trabajar SIN Internet en el aula.
#  El contexto de construccion es la carpeta de la sesion (ver docker-compose.yml).
#  Esta construccion SI necesita Internet (go install y descarga de las bases).
#  Los comentarios solo pueden ir en lineas propias que empiezan con #.
# ============================================================================

# ---- ETAPA 1: instalar las herramientas y descargar las bases --------------
FROM golang:1.26 AS herramientas
# Versiones FIJAS: asi la clase de manana da lo mismo que la de hoy.
# (osv-scanner v2.6 y v2.7 ya exigen Go 1.27; con Go 1.26 la ultima instalable es v2.5.1.)
RUN go install golang.org/x/vuln/cmd/govulncheck@v1.10.0 \
 && go install github.com/google/osv-scanner/v2/cmd/osv-scanner@v2.5.1
# 1) Copia de la base de Go (vuln.go.dev): el indice y un archivo JSON por aviso.
#    govulncheck la leera despues con -db file:///vulndb
RUN mkdir -p /vulndb/index /vulndb/ID && cd /vulndb \
 && for f in db.json modules.json vulns.json; do curl -fsS "https://vuln.go.dev/index/$f" -o "index/$f"; done \
 && for f in db.json.gz modules.json.gz vulns.json.gz; do curl -fsS "https://vuln.go.dev/index/$f" -o "index/$f"; done \
 && grep -o '"id":"GO-[0-9]*-[0-9]*"' index/vulns.json | cut -d'"' -f4 \
    | xargs -P 16 -I{} curl -fsS "https://vuln.go.dev/ID/{}.json" -o "ID/{}.json" \
 && echo "avisos descargados: $(ls ID | wc -l)" && cat index/db.json
# 2) Copia de la base de osv-scanner (ecosistema Go): un escaneo de prueba con
#    --download-offline-databases la deja en la cache; despues se usa con --offline.
ENV XDG_CACHE_HOME=/cache
COPY api/go.mod /tmp/prueba/go.mod
RUN osv-scanner scan source --offline-vulnerabilities --download-offline-databases -L /tmp/prueba/go.mod || true

# ---- ETAPA 2: imagen de trabajo ---------------------------------------------
FROM golang:1.26
COPY --from=herramientas /go/bin/govulncheck /go/bin/osv-scanner /usr/local/bin/
COPY --from=herramientas /vulndb /vulndb
COPY --from=herramientas /cache /cache
# Sin red para Go: nada se descarga. Solo se usan las carpetas vendor/.
ENV XDG_CACHE_HOME=/cache GOFLAGS=-mod=vendor GOPROXY=off GOTOOLCHAIN=local GOVULNDB=file:///vulndb
# El codigo a analizar: dos copias del proyecto. "inseguro" es api/ tal cual
# (yaml.v2 v2.2.2); "seguro" es api/ con go.mod, go.sum y vendor/ de deps-seguro/.
COPY api/ /fuente/inseguro/
COPY api/ /fuente/seguro/
RUN cd /fuente/seguro && rm -rf go.mod go.sum vendor \
 && cp -r deps-seguro/go.mod deps-seguro/go.sum deps-seguro/vendor .
COPY herramientas/sca/sin-llamada.sh /usr/local/bin/sin-llamada.sh
WORKDIR /fuente
