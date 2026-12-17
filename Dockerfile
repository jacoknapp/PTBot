# syntax=docker/dockerfile:1
# CI resolves the two floating defaults to exact digests before testing.
ARG GO_IMAGE=golang:latest
ARG RUNTIME_IMAGE=gcr.io/distroless/static:nonroot
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS builder
WORKDIR /src
ENV GOTOOLCHAIN=local CGO_ENABLED=0
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
RUN set -eu; \
    if [ "$TARGETARCH" = arm ] && [ -n "$TARGETVARIANT" ]; then \
        export GOARM="${TARGETVARIANT#v}"; \
    fi; \
    GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -mod=readonly -trimpath -ldflags="-s -w" -o /out/ptbot .

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=builder /out/ptbot /app/ptbot
USER nonroot:nonroot
# Exercise each actual target binary without loading a config or logging in.
RUN ["/app/ptbot", "-h"]
ENTRYPOINT ["/app/ptbot"]
CMD ["-config", "/data/config.json"]
