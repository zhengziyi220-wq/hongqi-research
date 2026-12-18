# syntax=docker/dockerfile:1

ARG GO_VERSION=1.27
ARG ALPINE_VERSION=3.22

FROM golang:${GO_VERSION}-alpine AS build
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/tbox-tsp-server .

FROM alpine:${ALPINE_VERSION}
RUN apk add --no-cache ca-certificates tzdata
RUN addgroup -S -g 10001 tbox && adduser -S -u 10001 -G tbox tbox
WORKDIR /app
COPY --from=build /out/tbox-tsp-server /app/tbox-tsp-server
RUN mkdir -p /data && chown -R tbox:tbox /data
USER tbox

ENV TZ=Asia/Shanghai \
    TSP_LISTEN=:1088 \
    HTTP_BIND=0.0.0.0:8080 \
    ROOTKEY_FILE=/data/rootkey.conf \
    LOG_FORMAT=json \
    LOG_LEVEL=info

EXPOSE 1088 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1

ENTRYPOINT ["/app/tbox-tsp-server"]
