# the scanners, pinned by digest: syft 1.58.0 and grype 0.124.0
FROM anchore/syft@sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03 AS syft
FROM anchore/grype@sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77 AS grype

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum* ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
# a failing test stops the image build; the caches keep repeated builds small
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go vet ./... && go test ./... && \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /hullcheck .

FROM alpine:3.25
# upgrade first: the base image can be days behind Alpine's security fixes
RUN apk upgrade --no-cache && apk add --no-cache ca-certificates tzdata
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=build /hullcheck /usr/local/bin/hullcheck
COPY LICENSE licenses /licenses/
# the page runs without privileges (99:100 is Unraid's nobody:users); the
# short-lived workers it starts run as root inside, locked down, because they
# must be able to read every file of an image
USER 99:100
VOLUME /data
EXPOSE 8087
HEALTHCHECK --interval=30s --timeout=5s CMD wget -qO- http://127.0.0.1:8087/healthz || exit 1
ENTRYPOINT ["/usr/local/bin/hullcheck"]
CMD ["serve"]
