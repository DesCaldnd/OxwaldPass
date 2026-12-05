# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS builder

WORKDIR /src

RUN apk add --no-cache ca-certificates git

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG OXWALDPASS_REVISION
ARG OXWALDPASS_RELEASE_VERSION
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w -X main.releaseRevision=${OXWALDPASS_REVISION} -X main.releaseVersion=${OXWALDPASS_RELEASE_VERSION}" -o /out/oxwaldpass ./cmd/oxwaldpass

FROM gcr.io/distroless/static-debian12:nonroot

COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /out/oxwaldpass /oxwaldpass

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/oxwaldpass", "healthcheck"]

ENTRYPOINT ["/oxwaldpass"]
CMD ["serve"]
