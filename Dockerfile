FROM golang:1.27-alpine AS builder
ARG GOPROXY=https://proxy.golang.org,direct
ARG GOSUMDB=sum.golang.org
ENV GOPROXY=${GOPROXY} GOSUMDB=${GOSUMDB}
RUN apk add --no-cache gcc musl-dev curl bash
WORKDIR /build
COPY go.mod go.sum ./
COPY plugins/protocol/go.mod plugins/protocol/go.sum ./plugins/protocol/
COPY plugins/sdk/go.mod plugins/sdk/go.sum ./plugins/sdk/
COPY plugins/ebpf-sensor/go.mod plugins/ebpf-sensor/go.sum ./plugins/ebpf-sensor/
COPY plugins/relay/go.mod plugins/relay/go.sum ./plugins/relay/
COPY plugins/vuln-scanner/go.mod plugins/vuln-scanner/go.sum ./plugins/vuln-scanner/
COPY plugins/baseline-scanner/go.mod plugins/baseline-scanner/go.sum ./plugins/baseline-scanner/
RUN go mod download
RUN cd plugins/ebpf-sensor && go mod download
RUN cd plugins/relay && go mod download && cd ../vuln-scanner && go mod download
RUN cd plugins/baseline-scanner && go mod download
COPY . .
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=1 go build -ldflags "-s -w -X github.com/tuxbuddy/manage-agent/internal/version.Version=${VERSION} -X github.com/tuxbuddy/manage-agent/internal/version.Commit=${COMMIT}" -o manage-agent ./cmd/manage-agent
# ebpf-sensor 诊断/观测插件（#78）：纯 Go 静态二进制（BPF 对象已 go:embed 入库，无 clang 依赖）。
RUN cd plugins/ebpf-sensor && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /build/ebpf_sensor ./cmd/sensor
# relay 通用多跳中继插件（r31）：纯 Go 静态二进制（yamux），清单默认 enable:false。
RUN cd plugins/relay && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /build/relay .
# vuln-scanner 漏洞深扫插件（#123）：纯 Go，trivy 可选组件由镜像组装方按需 fetch-trivy.sh 预置。
RUN cd plugins/vuln-scanner && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /build/vuln_scanner .
# baseline-scanner 安全基线扫描插件（#126）：纯 Go，Lynis 可选组件构建期
# 按 fetch-lynis.sh 锁定版本捆绑（脚本内 sha256 校验，失败即断构建）。
RUN cd plugins/baseline-scanner && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /build/baseline_scanner .
RUN bash scripts/fetch-lynis.sh /build/lynis-bundle

FROM alpine:3.25
RUN apk --no-cache add ca-certificates
COPY --from=builder /build/manage-agent /usr/local/bin/manage-agent
# 内置 ebpf_sensor 插件（#78）：此前镜像只有主程序，诊断任务下发即 failed
# （ebpf sensor unavailable）。二进制在 PATH（/usr/local/bin）并在插件清单
# exec_path 路径各放一份；清单默认 enable:false（安全默认，显式启用才加载 BPF）。
COPY --from=builder /build/ebpf_sensor /usr/local/bin/ebpf_sensor
COPY --from=builder /build/plugins/ebpf-sensor/ebpf_sensor.yml /opt/manage-agent/plugin-conf/ebpf_sensor.yml
COPY --from=builder /build/relay /usr/local/bin/relay
COPY --from=builder /build/vuln_scanner /usr/local/bin/vuln_scanner
COPY --from=builder /build/baseline_scanner /usr/local/bin/baseline_scanner
COPY --from=builder /build/plugins/relay/relay.yaml /opt/manage-agent/plugin-conf/relay.yaml
COPY --from=builder /build/plugins/vuln-scanner/vuln_scanner.yml /opt/manage-agent/plugin-conf/vuln_scanner.yml
COPY --from=builder /build/plugins/baseline-scanner/baseline_scanner.yml /opt/manage-agent/plugin-conf/baseline_scanner.yml
RUN mkdir -p /opt/manage-agent/data /opt/manage-agent/plugin-conf /opt/manage-agent/plugins/ebpf_sensor /opt/manage-agent/plugins/relay /opt/manage-agent/plugins/vuln_scanner /opt/manage-agent/plugins/baseline_scanner \
 && cp /usr/local/bin/ebpf_sensor /opt/manage-agent/plugins/ebpf_sensor/ebpf_sensor \
 && cp /usr/local/bin/relay /opt/manage-agent/plugins/relay/relay \
 && cp /usr/local/bin/vuln_scanner /opt/manage-agent/plugins/vuln_scanner/vuln_scanner \
 && cp /usr/local/bin/baseline_scanner /opt/manage-agent/plugins/baseline_scanner/baseline_scanner
# 插件种子目录（特权 DaemonSet 下宿主 /opt/manage-agent 会遮住容器同名路径，
# DS 的 prepare initContainer 从这里把插件刷新进宿主持久目录——见 k8s/base
# manage-agent.yaml prepare 块；plugin-conf 清单「已存在不覆盖」）。
RUN mkdir -p /usr/local/share/manage-agent/plugins/ebpf_sensor /usr/local/share/manage-agent/plugins/relay \
 && mkdir -p /usr/local/share/manage-agent/plugins/vuln_scanner /usr/local/share/manage-agent/plugins/baseline_scanner \
 && cp /usr/local/bin/ebpf_sensor /usr/local/share/manage-agent/plugins/ebpf_sensor/ebpf_sensor \
 && cp /usr/local/bin/relay /usr/local/share/manage-agent/plugins/relay/relay \
 && cp /usr/local/bin/vuln_scanner /usr/local/share/manage-agent/plugins/vuln_scanner/vuln_scanner \
 && cp /usr/local/bin/baseline_scanner /usr/local/share/manage-agent/plugins/baseline_scanner/baseline_scanner
COPY --from=builder /build/lynis-bundle/ /usr/local/share/manage-agent/plugins/baseline_scanner/lynis/
COPY --from=builder /build/plugins/ebpf-sensor/ebpf_sensor.yml /usr/local/share/manage-agent/plugin-conf/ebpf_sensor.yml
COPY --from=builder /build/plugins/relay/relay.yaml /usr/local/share/manage-agent/plugin-conf/relay.yaml
COPY --from=builder /build/plugins/vuln-scanner/vuln_scanner.yml /usr/local/share/manage-agent/plugin-conf/vuln_scanner.yml
COPY --from=builder /build/plugins/baseline-scanner/baseline_scanner.yml /usr/local/share/manage-agent/plugin-conf/baseline_scanner.yml
ENTRYPOINT ["manage-agent"]
CMD ["-config", "/opt/manage-agent/config.yaml"]
