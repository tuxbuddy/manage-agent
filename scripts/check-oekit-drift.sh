#!/usr/bin/env bash
# check-oekit-drift.sh —— oekit/oagentkit 依赖漂移门禁（manage-service#27）。
#
# 比对三方：
#   1. go.mod require（direct+indirect）中的 github.com/{oekit,oagentkit}/* 版本
#      vs scripts/oekit-version-matrix.txt 钉版矩阵；
#   2. go.mod toolchain 行 vs 矩阵声明；
#   3. 反向：矩阵里的条目必须仍存在于 go.mod（防过期钉版残留）。
# 任一漂移即非零退出 —— CI 调用本脚本，漂移即红。
#
# 实现说明：用 `go mod edit -json`（纯本地解析，不联网、不触发模块下载），
# jq 解析后与矩阵 diff。升级 oekit 同 PR 改矩阵，升级 PR 附 CI 绿证据。
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
MATRIX="$ROOT/scripts/oekit-version-matrix.txt"
cd "$ROOT"

if [ ! -f "$MATRIX" ]; then
    echo "✗ 矩阵文件不存在: $MATRIX" >&2
    exit 1
fi

# ---- 1. 解析 go.mod 中的 oekit/oagentkit require ---------------------------
actual=$(go mod edit -json \
    | jq -r '(.Require // [])[] | "\(.Path) \(.Version)"' \
    | grep -E '^github\.com/(oekit|oagentkit)/' \
    | sort || true)

# ---- 2. 解析矩阵 -----------------------------------------------------------
expected=$(grep -E '^github\.com/(oekit|oagentkit)/' "$MATRIX" \
    | awk '{print $1, $2}' \
    | sort || true)

drift=0

# go.mod 有、矩阵没有 / 版本不一致：diff 会同时展示两个方向。
if [ "$actual" != "$expected" ]; then
    echo "✗ oekit/oagentkit 版本与团队矩阵漂移（左=go.mod，右=矩阵）：" >&2
    diff <(echo "$actual") <(echo "$expected") >&2 || true
    echo "→ 升级请同 PR 更新 scripts/oekit-version-matrix.txt；升级 PR 需附 CI 绿 + 关键用例证据。" >&2
    drift=1
fi

# ---- 3. toolchain 行 -------------------------------------------------------
# go.mod 无 toolchain 行时回退比对 go 指令（go mod tidy 会删掉与 go 指令
# 相同版本的 toolchain 行——该场景下 go 指令即钉版事实）。
want_toolchain=$(awk '$1 == "toolchain" {print $2}' "$MATRIX")
have_toolchain=$(awk '$1 == "toolchain" {print $2}' go.mod)
if [ -z "$have_toolchain" ]; then
    have_toolchain=$(awk '$1 == "go" {print "go" $2}' go.mod)
fi
if [ -z "$want_toolchain" ]; then
    echo "✗ 矩阵缺少 toolchain 声明（toolchain <version>）" >&2
    drift=1
elif [ "$have_toolchain" != "$want_toolchain" ]; then
    echo "✗ go.mod toolchain 漂移：go.mod=「${have_toolchain:-无}」矩阵=「${want_toolchain}」" >&2
    drift=1
fi

if [ "$drift" -ne 0 ]; then
    echo "✗ check-oekit-drift: 发现漂移" >&2
    exit 1
fi

echo "✓ check-oekit-drift: $(echo "$actual" | grep -c .) 个 oekit/oagentkit 模块与矩阵一致，toolchain=$have_toolchain"
