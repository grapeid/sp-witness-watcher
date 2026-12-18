# Base images are named in full and pinned by digest, so any builder (Docker, or Podman with no
# short-name search) pulls the same bytes. Move a digest on purpose, never by a tag moving.
FROM docker.io/library/golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59 AS build
WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /witness-watcher ./cmd/server
RUN CGO_ENABLED=0 go build -o /repair-sequences ./cmd/repair-sequences

FROM docker.io/library/alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
RUN apk add --no-cache ca-certificates
WORKDIR /app
ENV WW_DATA_DIR=/data
ENV PORT=8092
ENV HOST=0.0.0.0
VOLUME ["/data"]
COPY --from=build /witness-watcher /app/witness-watcher
COPY --from=build /repair-sequences /app/repair-sequences
EXPOSE 8092
HEALTHCHECK --interval=30s --timeout=5s \
  CMD wget -qO- http://127.0.0.1:8092/health || exit 1
CMD ["/app/witness-watcher"]