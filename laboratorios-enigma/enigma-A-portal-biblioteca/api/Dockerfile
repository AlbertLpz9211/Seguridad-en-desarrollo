FROM golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY vendor/ ./vendor/
COPY *.go ./
RUN CGO_ENABLED=0 go test -mod=vendor -count=1 .
RUN CGO_ENABLED=0 go build -mod=vendor -o /bin/portal .

FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /bin/portal /app/portal
USER nonroot:nonroot
ENTRYPOINT ["/app/portal"]
