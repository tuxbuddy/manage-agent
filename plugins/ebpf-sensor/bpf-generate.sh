#!/usr/bin/env bash
# bpf-generate.sh — 用 bpf2go 编译探针 BPF C 源码（小端/大端双目标）。
#
# 用法（由各探针包的 //go:generate 调用，cwd = 探针包目录）：
#   bash ../../../bpf-generate.sh <directive 名> <源文件> [更多源文件…]
#
# 产物（与源码一同入库，确保无 clang 环境也能构建）：
#   <name>_bpfel.go / <name>_bpfeb.go / <name>_bpfel.o / <name>_bpfeb.o
#
# clang 定位顺序：$BPF_CLANG → PATH 中带 BPF 后端的 clang → Homebrew LLVM。
# 找不到带 BPF 后端的 clang 时跳过并打印提示（退出码 0，不阻断 go generate）。
set -euo pipefail

if [ $# -lt 2 ]; then
	echo "usage: bpf-generate.sh <name> <source.c> [...]" >&2
	exit 2
fi

name="$1"
shift

cd "$(pwd)" # go:generate 的 cwd 即探针包目录

find_clang() {
	local candidates=()
	[ -n "${BPF_CLANG:-}" ] && candidates+=("$BPF_CLANG")
	candidates+=(clang clang-18 clang-19 clang-20 clang-21 /opt/homebrew/opt/llvm/bin/clang /usr/local/opt/llvm/bin/clang)
	local c
	for c in "${candidates[@]}"; do
		[ -x "$c" ] || continue
		if echo 'int main(){}' | "$c" -target bpf -c -x c -o /dev/null - 2>/dev/null; then
			echo "$c"
			return 0
		fi
	done
	return 1
}

CLANG_BIN="$(find_clang)" || {
	echo "[bpf-generate] skip $name: 未找到带 BPF 后端的 clang（可设 BPF_CLANG 指定）" >&2
	exit 0
}

# bpf2go 还需要 llvm-strip（与 clang 同目录时自动补到 PATH）。
CLANG_DIR="$(cd "$(dirname "$CLANG_BIN")" && pwd)"
case ":$PATH:" in
	*":$CLANG_DIR:"*) ;;
	*) PATH="$CLANG_DIR:$PATH"; export PATH ;;
esac
if ! command -v llvm-strip >/dev/null 2>&1; then
	echo "[bpf-generate] skip $name: 缺少 llvm-strip（bpf2go 需要）" >&2
	exit 0
fi

# 头文件位于 internal/probes/bpf（含 vendored libbpf 头与 sensor_bpf.h），
# 以 <bpf/…> 形式引用，因此 -I 指向其上级目录。
# BPF_CFLAGS_EXTRA 可注入额外编译开关（如 -DSENSOR_USE_PERFBUF 生成 perfbuf 变体）。
CFLAGS="-O2 -g -Wall -Wno-unused-parameter -Wno-unknown-warning-option -Wno-default-const-init-var-unsafe -I.. ${BPF_CFLAGS_EXTRA:-}"

# go:generate 会注入 GOPACKAGE（导入路径）；bpf2go 只取其末段包名写入
# package 子句，手动调用时直接给包名。
if [ -z "${GOPACKAGE:-}" ]; then
	GOPACKAGE="$(basename "$PWD")"
	export GOPACKAGE
fi

echo "[bpf-generate] $name <- $* (clang: $CLANG_BIN, GOPACKAGE=$GOPACKAGE)" >&2
# 产物入库；编译失败视为致命（带 BPF 后端的 clang 在手却编不过=源码错误）。
exec env GOWORK=off go run github.com/cilium/ebpf/cmd/bpf2go \
	-cc "$CLANG_BIN" \
	-cflags "$CFLAGS" \
	"$name" "$@"
