# ============================================================================
#  api/Dockerfile  ·  Empaqueta la mesa de ayuda de la S22
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Dos etapas, como en S16, S17, S20 y S21. Solo biblioteca estandar de Go:
#  no hay vendor/ y la imagen se construye sin Internet.
# ============================================================================

# ---- ETAPA 1: probar y compilar -------------------------------------------
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
# Las pruebas corren DENTRO de la construccion: si fallan, no hay imagen.
RUN CGO_ENABLED=0 go test -count=1 .
RUN CGO_ENABLED=0 go build -o /bin/mesa .

# ---- ETAPA 2: ejecutar ------------------------------------------------------
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/mesa /app/mesa
USER nonroot:nonroot
ENTRYPOINT ["/app/mesa"]
