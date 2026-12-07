# ============================================================================
#  Dockerfile  ·  Receta para empaquetar la API de S18 en una imagen
#  Seguridad en Desarrollo de Software (DSING007) — Universidad Nueva Galicia
# ----------------------------------------------------------------------------
#  Dos etapas (compilar y ejecutar) y dependencias vendorizadas (-mod=vendor):
#  la imagen se construye sin Internet. Los comentarios solo pueden ir en
#  lineas propias que empiezan con #.
#
#  Novedad de S18: el argumento DEPS elige QUE VERSION de la dependencia entra
#  al binario. "inseguro" usa api/go.mod (yaml.v2 v2.2.2, vulnerable);
#  "seguro" usa api/deps-seguro/ (yaml.v2 v2.4.0, corregida).
# ============================================================================

# ---- ETAPA 1: compilar -----------------------------------------------------
FROM golang:1.26 AS build
# DEPS llega desde docker-compose.yml (build.args). Por defecto, inseguro.
ARG DEPS=inseguro
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor/ vendor/
COPY deps-seguro/ deps-seguro/
COPY *.go openapi.yaml ./
# Si DEPS=seguro, reemplazamos go.mod, go.sum y vendor/ por los corregidos.
RUN if [ "$DEPS" = "seguro" ]; then rm -rf go.mod go.sum vendor && cp -r deps-seguro/go.mod deps-seguro/go.sum deps-seguro/vendor . ; fi
# Dejamos a la vista (en el registro de la construccion) que version entro.
RUN echo "DEPS=$DEPS" && grep yaml.v2 go.mod
# Corremos las pruebas DENTRO de la construccion: si algo falla, no hay imagen.
RUN CGO_ENABLED=0 go test -mod=vendor -count=1 .
RUN CGO_ENABLED=0 go build -mod=vendor -o /bin/api .

# ---- ETAPA 2: ejecutar ------------------------------------------------------
# distroless: sin shell ni utilidades = menor superficie de ataque.
FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/api /app/api
COPY --from=build /src/openapi.yaml /app/openapi.yaml
# La API (8080) y el panel de depuracion (9090). Ninguno se publica al anfitrion.
EXPOSE 8080 9090
# Corremos como usuario sin privilegios (minimo privilegio).
USER nonroot:nonroot
ENTRYPOINT ["/app/api"]
