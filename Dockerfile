# SPDX-License-Identifier: AGPL-3.0-only
# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM node:24-alpine AS ext
WORKDIR /ext
COPY extension/package.json extension/package-lock.json ./
RUN npm ci --ignore-scripts
COPY extension/ ./
RUN npm run build && npm test

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src/server
COPY proto/ /src/proto/
COPY server/go.mod server/go.sum ./
RUN go mod download
COPY server/ ./
COPY --from=ext /ext/build/ ./internal/app/extbundle/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/findmichi-server ./cmd/findmichi-server \
 && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/findmichi-server /app/findmichi-server
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
ENV FM_DATA_DIR=/data
VOLUME ["/data"]
EXPOSE 8080 3128 9443/udp
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/app/findmichi-server", "healthcheck"]
ENTRYPOINT ["/app/findmichi-server"]
