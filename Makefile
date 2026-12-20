VERSION ?= 0.5.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE    ?= $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS := -X github.com/tuxbuddy/manage-agent/internal/version.Version=$(VERSION) \
           -X github.com/tuxbuddy/manage-agent/internal/version.Commit=$(COMMIT) \
           -X github.com/tuxbuddy/manage-agent/internal/version.BuildDate=$(DATE) \
           -s -w

BINDIR ?= ../bin
BIN    := manage-agent

# STATIC=1 时产出静态链接的 agent：不依赖构建机的 libc，同一个二进制可运行在
# glibc（OpenCloudOS / CentOS / Ubuntu / Debian）与 musl（Alpine）系统上。
# agent 本体因依赖 sqlite 需要 cgo，用 -extldflags -static 静态链接；两个采集
# 插件不使用 cgo，直接以 CGO_ENABLED=0 构建为纯 Go 静态程序。
# 在 musl 工具链下构建（例如 golang:<版本>-alpine 容器）结果最干净。
# 默认（STATIC=0）保持原行为，产物依赖构建机的 libc。
STATIC ?= 0
AGENT_TAGS    :=
AGENT_LDFLAGS :=
PLUGIN_CGO    :=
ifeq ($(STATIC),1)
AGENT_TAGS    := -tags osusergo,netgo
AGENT_LDFLAGS := -extldflags -static
PLUGIN_CGO    := CGO_ENABLED=0
endif

.PHONY: build test vet clean

build:
	@mkdir -p $(BINDIR)
	CGO_ENABLED=1 go build -trimpath $(AGENT_TAGS) -ldflags "$(LDFLAGS) $(AGENT_LDFLAGS)" -o $(BINDIR)/$(BIN) ./cmd/$(BIN)
	$(PLUGIN_CGO) ./plugins/os-monitor/build.sh
	$(PLUGIN_CGO) ./plugins/sysinfo-collector/build.sh
	$(PLUGIN_CGO) ./plugins/kernel-monitor/build.sh
	# kmsg-monitor（#89）/ exporter-bridge（#97）新插件：骨架同款 build.sh
	# 产 bin/plugins/<bin>/ + bin/plugin-conf/<清单>.yml，随 tar 包分发。
	$(PLUGIN_CGO) ./plugins/kmsg-monitor/build.sh
	$(PLUGIN_CGO) ./plugins/exporter-bridge/build.sh
	# relay（r31）：通用多跳中继 daemon 插件（默认关，配置由控制台下发）。
	$(PLUGIN_CGO) ./plugins/relay/build.sh
	# vuln-scanner（#123）：漏洞深扫插件（默认关，trivy 可选组件由
	# scripts/fetch-trivy.sh 按需落位）。
	$(PLUGIN_CGO) ./plugins/vuln-scanner/build.sh
	# baseline-scanner（#126）：安全基线扫描插件（默认关，Lynis 可选组件由
	# scripts/fetch-lynis.sh 按需落位）。
	$(PLUGIN_CGO) ./plugins/baseline-scanner/build.sh

test:
	go test ./... -short

vet:
	go vet ./...

clean:
	rm -f $(BINDIR)/$(BIN)

test-race:
	go test -race ./... -count=1

test-cover:
	go test ./... -coverprofile=coverage.out -count=1
	go tool cover -func=coverage.out | tail -1
