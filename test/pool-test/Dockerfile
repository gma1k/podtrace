# Connection-pool workload for test/pool-test-pod.yaml. The SQLite driver needs
# cgo, so the binary is linked statically to run without a C library.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY pool-test-app.go ./
RUN CGO_ENABLED=1 go build -ldflags '-linkmode external -extldflags "-static"' -o /pool-test .

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /pool-test /pool-test
ENTRYPOINT ["/pool-test"]
