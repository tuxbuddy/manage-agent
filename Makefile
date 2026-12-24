VERSION ?= 0.6.0
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo "unknown")
DATE    ?= $(shell date -u '+%Y-%m-%dT%H:%M:%SZ')
LDFLAGS := -X github.com/tuxbuddy/manage-agent/internal/version.Version=$(VERSION) \
           -X github.com/tuxbuddy/manage-agent/internal/version.Commit=$(COMMIT) \
           -X github.com/tuxbuddy/manage-agent/internal/version.BuildDate=$(DATE) \
           -s -w

BINDIR ?= ../bin
BIN    := manage-agent

# 插件已拆到独立仓库 tuxbuddy/manage-plugins（SDK/协议/共享库/内置插件独立迭代）。
# build 目标会把插件仓按根 tag pin 构建，并把产物并入本仓 $(BINDIR)：
#   PLUGINS_DIR     本地插件仓检出路径（缺省 ../manage-plugins；不存在时自动浅克隆）
#   PLUGINS_VERSION 自动克隆时钉住的插件仓根 tag（升级插件时改这里）
PLUGINS_DIR     ?= ../manage-plugins
PLUGINS_VERSION ?= v0.2.0

# STATIC=1 时产出静态链接的 agent：不依赖构建机的 libc，同一个二进制可运行在
# glibc（OpenCloudOS / CentOS / Ubuntu / Debian）与 musl（Alpine）系统上。
# agent 本体因依赖 sqlite 需要 cgo，用 -extldflags -static 静态链接；插件产物
# 由插件仓 Makefile 以纯 Go 静态（CGO_ENABLED=0）构建。
# 在 musl 工具链下构建（例如 golang:<版本>-alpine 容器）结果最干净。
# 默认（STATIC=0）保持原行为，产物依赖构建机的 libc。
STATIC ?= 0
AGENT_TAGS    :=
AGENT_LDFLAGS :=
ifeq ($(STATIC),1)
AGENT_TAGS    := -tags osusergo,netgo
AGENT_LDFLAGS := -extldflags -static
endif

.PHONY: build build-agent fetch-plugins build-plugins test test-plugins vet clean test-race test-cover

build: build-agent build-plugins

build-agent:
	@mkdir -p $(BINDIR)
	CGO_ENABLED=1 go build -trimpath $(AGENT_TAGS) -ldflags "$(LDFLAGS) $(AGENT_LDFLAGS)" -o $(BINDIR)/$(BIN) ./cmd/$(BIN)

fetch-plugins:
	@PLUGINS_DIR="$(PLUGINS_DIR)" PLUGINS_VERSION="$(PLUGINS_VERSION)" bash ./scripts/fetch-plugins.sh >/dev/null

build-plugins: fetch-plugins
	$(MAKE) -C "$(PLUGINS_DIR)" build BIN_ROOT="$(abspath $(BINDIR))"

test:
	go test ./... -short

test-plugins:
	@DIR="$$(PLUGINS_DIR="$(PLUGINS_DIR)" PLUGINS_VERSION="$(PLUGINS_VERSION)" bash ./scripts/fetch-plugins.sh)" && $(MAKE) -C "$$DIR" test

vet:
	go vet ./...

clean:
	rm -f $(BINDIR)/$(BIN)

test-race:
	go test -race ./... -count=1

test-cover:
	go test ./... -coverprofile=coverage.out -count=1
	go tool cover -func=coverage.out | tail -1
