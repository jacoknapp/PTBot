# syntax=docker/dockerfile:1.6
FROM --platform=$BUILDPLATFORM golang:1.26.12 AS builder
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
ENV CGO_ENABLED=0
RUN go mod tidy && go mod download github.com/bwmarrin/discordgo
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
RUN set -eu; \
    if [ "$TARGETARCH" = arm ] && [ -n "$TARGETVARIANT" ]; then \
        export GOARM="${TARGETVARIANT#v}"; \
    fi; \
    GOOS="$TARGETOS" GOARCH="$TARGETARCH" go build -ldflags="-s -w" -o /out/ptbot .

FROM gcr.io/distroless/static:nonroot
WORKDIR /app
COPY --from=builder /out/ptbot /app/ptbot
USER nonroot:nonroot
ENTRYPOINT ["/app/ptbot"]
CMD ["-config", "/data/config.json"]
