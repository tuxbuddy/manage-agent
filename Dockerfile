FROM golang:1.25-alpine AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /build
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -ldflags "-s -w" -o ocm-agent ./cmd/ocm-agent

FROM alpine:3.19
RUN apk --no-cache add ca-certificates
COPY --from=builder /build/ocm-agent /usr/local/bin/ocm-agent
RUN mkdir -p /opt/ocm-agent/data
ENTRYPOINT ["ocm-agent"]
CMD ["-config", "/opt/ocm-agent/config.yaml"]
