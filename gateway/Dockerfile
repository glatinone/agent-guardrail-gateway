# syntax=docker/dockerfile:1
# Build context: gateway/
FROM golang:1.24 AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/gateway ./cmd/gateway \
 && mkdir -p /out/var/log/guardrail /out/etc/guardrail

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/gateway /gateway
# Owned by the nonroot user so a fresh Docker volume mounted here inherits writable ownership.
COPY --from=build --chown=65532:65532 /out/var/log/guardrail /var/log/guardrail
COPY --from=build /out/etc/guardrail /etc/guardrail
ENV GATEWAY_POLICY=/etc/guardrail/policy.yaml
EXPOSE 8080 8090
USER 65532:65532
# Distroless has no shell or curl; the binary's own health subcommand is not part of the contract,
# so health is checked by compose/Kubernetes probes instead of a Docker HEALTHCHECK.
ENTRYPOINT ["/gateway"]
