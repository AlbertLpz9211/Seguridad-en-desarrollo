# ============================================================================
#  Dockerfile  ·  Receta para empaquetar el laboratorio S17 en UNA imagen
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Dos etapas, como en CWE-89 y S16. Este laboratorio usa SOLO la biblioteca
#  estandar de Go (crypto/tls, crypto/x509): no hay dependencias externas ni
#  carpeta vendor/, y la imagen se construye sin Internet.
#  Los comentarios solo pueden ir en lineas propias que empiezan con #.
# ============================================================================

# ---- ETAPA 1: compilar, probar y fabricar certificados --------------------
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
# Las pruebas corren DENTRO de la construccion: si algo falla, no hay imagen.
RUN CGO_ENABLED=0 go test -count=1 .
RUN CGO_ENABLED=0 go build -o /bin/lab .
# Fabricamos los certificados AQUI, una sola vez: asi la API, el intermediario
# y el cliente comparten la MISMA CA. (Cada reconstruccion fabrica otros.)
RUN /bin/lab certs

# ---- ETAPA 2: ejecutar ------------------------------------------------------
# distroless: sin shell ni utilidades = menor superficie de ataque.
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/lab /app/lab
# --chown: los archivos pertenecen al usuario sin privilegios que ejecuta.
COPY --from=build --chown=nonroot:nonroot /certs /certs
USER nonroot:nonroot
ENTRYPOINT ["/app/lab"]
