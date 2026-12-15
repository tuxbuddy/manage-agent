FROM golang:1.27-alpine AS builder
RUN apk add --no-cache gcc musl-dev
WORKDIR /build
COPY go.mod go.sum ./
COPY plugins/protocol/go.mod plugins/protocol/go.sum ./plugins/protocol/
COPY plugins/sdk/go.mod plugins/sdk/go.sum ./plugins/sdk/
COPY plugins/ebpf-sensor/go.mod plugins/ebpf-sensor/go.sum ./plugins/ebpf-sensor/
RUN go mod download
RUN cd plugins/ebpf-sensor && go mod download
COPY . .
RUN CGO_ENABLED=1 go build -ldflags "-s -w" -o manage-agent ./cmd/manage-agent
# ebpf-sensor 诊断/观测插件（#78）：纯 Go 静态二进制（BPF 对象已 go:embed 入库，无 clang 依赖）。
RUN cd plugins/ebpf-sensor && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /build/ebpf_sensor ./cmd/sensor

FROM alpine:3.19
RUN apk --no-cache add ca-certificates
COPY --from=builder /build/manage-agent /usr/local/bin/manage-agent
# 内置 ebpf_sensor 插件（#78）：此前镜像只有主程序，诊断任务下发即 failed
# （ebpf sensor unavailable）。二进制在 PATH（/usr/local/bin）并在插件清单
# exec_path 路径各放一份；清单默认 enable:false（安全默认，显式启用才加载 BPF）。
COPY --from=builder /build/ebpf_sensor /usr/local/bin/ebpf_sensor
COPY --from=builder /build/plugins/ebpf-sensor/ebpf_sensor.yml /opt/manage-agent/plugin-conf/ebpf_sensor.yml
RUN mkdir -p /opt/manage-agent/data /opt/manage-agent/plugin-conf /opt/manage-agent/plugins/ebpf_sensor \
 && cp /usr/local/bin/ebpf_sensor /opt/manage-agent/plugins/ebpf_sensor/ebpf_sensor
ENTRYPOINT ["manage-agent"]
CMD ["-config", "/opt/manage-agent/config.yaml"]
