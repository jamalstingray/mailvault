# Builder ------------------------------------------------------------------
FROM golang:1.27.5-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=unknown
ARG BUILD_TIME=undefined

# BuildCommit is declared in cmd/mailvaultd/main.go (package main); main()
# copies it into app/daemon.BuildCommit at the top of every start-up, so -X
# must target main.BuildCommit here, not the daemon package's copy — the
# latter would be silently overwritten by main's own zero-value the instant
# main() runs, and the daemon would log build_commit=undefined forever.
#
# Two ways in, for builders that cannot pass --build-arg: BUILD_COMMIT and
# BUILD_TIME files in the build context win when present; otherwise the args
# above are used.
RUN commit="$(cat BUILD_COMMIT 2>/dev/null || echo "${COMMIT}")" \
    && built="$(cat BUILD_TIME 2>/dev/null || echo "${BUILD_TIME}")" \
    && CGO_ENABLED=0 go build -trimpath \
        -ldflags="-s -w -X main.BuildVersion=${VERSION} -X main.BuildCommit=${commit} -X main.BuildTime=${built}" \
        -o /out/mailvaultd ./cmd/mailvaultd

# Runtime --------------------------------------------------------------------
# alpine rather than distroless, so there is a shell for debugging.
FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
    && adduser -D -u 1000 mailvault

COPY --from=builder /out/mailvaultd /usr/local/bin/mailvaultd

USER mailvault

# 8888 - HTTP: the api role's public surface, or the /healthz-only listener
#        the smtp role serves.
# 2525 - SMTP: uid 1000 cannot bind the privileged port 25, so set
#        SMTP_ADDRESS=0.0.0.0:2525 and map the public 25 to it.
# Only the HTTP port is EXPOSEd: platforms that health-check an exposed port
# would otherwise pick 2525, which the api role never listens on.
#
# The daemon's own default is port 3000, so the image names the port it
# exposes: without this it declared one port and listened on another. A
# deployment that sets HTTP_ADDRESS itself is unaffected.
ENV HTTP_ADDRESS=0.0.0.0:8888
EXPOSE 8888

ENTRYPOINT ["mailvaultd"]
