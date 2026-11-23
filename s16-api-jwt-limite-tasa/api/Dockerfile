# ============================================================================
#  Dockerfile  ·  Receta para empaquetar la API de S16 en una imagen
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Igual que en el laboratorio de CWE-89: dos etapas (compilar y ejecutar) y
#  dependencias vendorizadas (-mod=vendor), asi la imagen se construye sin
#  Internet. Los comentarios solo pueden ir en lineas propias que empiezan con #.
# ============================================================================

# ---- ETAPA 1: compilar -----------------------------------------------------
FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor/ vendor/
COPY *.go openapi.yaml ./
# Corremos las pruebas DENTRO de la construccion: si algo falla, no hay imagen.
RUN CGO_ENABLED=0 go test -mod=vendor -count=1 .
RUN CGO_ENABLED=0 go build -mod=vendor -o /bin/api .

# ---- ETAPA 2: ejecutar ------------------------------------------------------
# distroless: sin shell ni utilidades = menor superficie de ataque.
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/api /app/api
COPY --from=build /src/openapi.yaml /app/openapi.yaml
EXPOSE 8080
# Corremos como usuario sin privilegios (minimo privilegio).
USER nonroot:nonroot
ENTRYPOINT ["/app/api"]
