# ============================================================================
#  api/Dockerfile  ·  Empaqueta el portal de becas de la S21
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Dos etapas, como en S16, S17 y S20. Solo biblioteca estandar de Go: no hay
#  carpeta vendor/ y la imagen se construye sin Internet.
# ============================================================================

# ---- ETAPA 1: probar y compilar -------------------------------------------
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
COPY inseguro/ ./inseguro/
COPY seguro/ ./seguro/
# Las pruebas corren DENTRO de la construccion: si fallan, no hay imagen.
RUN CGO_ENABLED=0 go test -count=1 ./...
RUN CGO_ENABLED=0 go build -o /bin/portal .

# ---- ETAPA 2: ejecutar ------------------------------------------------------
# distroless: sin shell ni utilidades. Por eso el motor inseguro NO puede
# ejecutar `sh -c` aqui: es defensa en profundidad, no la correccion del fallo.
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/portal /app/portal
USER nonroot:nonroot
ENTRYPOINT ["/app/portal"]
