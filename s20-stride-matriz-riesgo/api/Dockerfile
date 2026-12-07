# ============================================================================
#  Dockerfile  ·  Receta para empaquetar el laboratorio S20 en UNA imagen
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Dos etapas, como en S16 y S17. Solo biblioteca estandar de Go: no hay
#  dependencias externas, asi que no hay carpeta vendor/ y la imagen se
#  construye sin Internet. Los comentarios van en lineas propias con #.
# ============================================================================

# ---- ETAPA 1: probar y compilar -------------------------------------------
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
# Las pruebas corren DENTRO de la construccion: si fallan, no hay imagen.
RUN CGO_ENABLED=0 go test -count=1 .
# Compilamos el programa y, aparte, el binario de pruebas (para la demo "pruebas").
RUN CGO_ENABLED=0 go build -o /bin/lab .
RUN CGO_ENABLED=0 go test -c -o /bin/lab.test .

# ---- ETAPA 2: ejecutar ------------------------------------------------------
# distroless: sin shell ni utilidades = menor superficie de ataque.
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/lab /app/lab
COPY --from=build /bin/lab.test /app/lab.test
# Usuario sin privilegios.
USER nonroot:nonroot
ENTRYPOINT ["/app/lab"]
