# Minimal OTLP/HTTP sink that logs printable strings from trace bodies, for e2e.
FROM golang:1.27.5-trixie@sha256:523e75d7317f946a01ec5c2be132f9b54a7440a23c82cc1c05410652921e8001 AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -o /otlp-sink .

FROM gcr.io/distroless/static-debian13:latest@sha256:4c2cd1dee442c9a99924a378c7c126fac8fef14771579ef567c3f2bdd7a5122a
COPY --from=build /otlp-sink /otlp-sink
ENTRYPOINT ["/otlp-sink"]
