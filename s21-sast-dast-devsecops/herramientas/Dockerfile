# ============================================================================
#  herramientas/Dockerfile  ·  La caja de herramientas de SAST del laboratorio
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Una sola imagen con los tres analizadores de la sesión. Se construye UNA
#  vez (necesita red); después corre sin Internet, igual que en S18.
#
#    gosec        analizador de seguridad (SAST) para Go
#    staticcheck  analizador de corrección y malas prácticas
#    govulncheck  compara las dependencias contra la base de vulnerabilidades
#                 de Go (esta sí consulta la red, salvo con base local)
# ============================================================================
FROM golang:1.26

# Versiones FIJAS: una tubería que no se puede reproducir no sirve de nada.
ARG GOSEC=v2.22.9
ARG STATICCHECK=2025.1.1
ARG GOVULNCHECK=v1.1.4

RUN go install github.com/securego/gosec/v2/cmd/gosec@${GOSEC} \
 && go install honnef.co/go/tools/cmd/staticcheck@${STATICCHECK} \
 && go install golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK}

WORKDIR /codigo
ENTRYPOINT ["/bin/bash", "-c"]
