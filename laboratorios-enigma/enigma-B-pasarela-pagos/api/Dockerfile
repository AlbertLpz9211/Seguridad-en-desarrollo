FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod ./
COPY *.go ./
RUN CGO_ENABLED=0 go test -count=1 .
RUN CGO_ENABLED=0 go build -o /bin/pasarela .

FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/pasarela /app/pasarela
USER nonroot:nonroot
ENTRYPOINT ["/app/pasarela"]
