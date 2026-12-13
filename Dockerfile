FROM golang:1.27-alpine AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /build
COPY go.mod go.sum ./
COPY plugins/protocol/go.mod plugins/protocol/go.sum ./plugins/protocol/
COPY plugins/sdk/go.mod plugins/sdk/go.sum ./plugins/sdk/
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -ldflags "-s -w" -o manage-agent ./cmd/manage-agent

FROM alpine:3.19
RUN apk --no-cache add ca-certificates
COPY --from=builder /build/manage-agent /usr/local/bin/manage-agent
RUN mkdir -p /opt/manage-agent/data
ENTRYPOINT ["manage-agent"]
CMD ["-config", "/opt/manage-agent/config.yaml"]
