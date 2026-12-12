#!/usr/bin/env bash
# 从 tuxbuddy/system-monitor 同步 BPF 事件黄金向量（manage-agent#19 第 2 条）。
#
# 用法：
#   scripts/sync-bpf-event-vectors.sh            # 取 system-monitor 的 main
#   scripts/sync-bpf-event-vectors.sh <ref>      # 锁定某个 ref（推荐用于发布）
#
# 同步后会把来源仓、路径、commit 与 sha256 记进 internal/bpfevent/testdata/SOURCE.md，
# 便于回溯「这批向量来自哪一次契约变更」。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="tuxbuddy/system-monitor"
SRC_PATH="docs/superpowers/specs/2026-12-12-bpf-event-vectors.json"
REF="${1:-main}"
DEST="$ROOT/internal/bpfevent/testdata/bpf-event-vectors.json"
SOURCE_MD="$ROOT/internal/bpfevent/testdata/SOURCE.md"

TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

curl -fsSL --max-time 120 "https://raw.githubusercontent.com/$REPO/$REF/$SRC_PATH" -o "$TMP"
python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$TMP"

mkdir -p "$(dirname "$DEST")"
cp "$TMP" "$DEST"

# macOS 只有 shasum，Linux 才有 sha256sum —— 两边都要能跑。
if command -v sha256sum >/dev/null 2>&1; then
  SHA="$(sha256sum "$TMP" | awk '{print $1}')"
else
  SHA="$(shasum -a 256 "$TMP" | awk '{print $1}')"
fi

# git ls-remote 在网络抖动时会长时间挂起：用 timeout 兜住（macOS 默认没有
# timeout，退化为直接调用；两种情况都不让脚本因网络问题整段失败）。
if command -v timeout >/dev/null 2>&1; then
  COMMIT="$(GIT_TERMINAL_PROMPT=0 timeout 60 git ls-remote "https://github.com/$REPO" "$REF" 2>/dev/null | awk '{print $1}' || true)"
else
  COMMIT="$(GIT_TERMINAL_PROMPT=0 git ls-remote "https://github.com/$REPO" "$REF" 2>/dev/null | awk '{print $1}' || true)"
fi
if [ -z "$COMMIT" ]; then
  COMMIT="$REF"
fi

# 注意：这里用 printf 而不是带反引号的 heredoc —— 未加引号的 heredoc 会对
# 反引号做命令替换，导致本脚本递归执行自己。
{
  printf '# 黄金向量来源\n\n'
  printf '本文件由 `scripts/sync-bpf-event-vectors.sh` 自动生成，请勿手改。\n\n'
  printf '| 项 | 值 |\n| --- | --- |\n'
  printf '| 来源仓库 | %s |\n' "$REPO"
  printf '| 来源路径 | %s |\n' "$SRC_PATH"
  printf '| 来源 commit | %s |\n' "$COMMIT"
  printf '| 引用 | %s |\n' "$REF"
  printf '| sha256 | %s |\n' "$SHA"
  printf '| 同步日期 | %s |\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '\nRust 侧同名实现：`crates/monitor-core/src/probeschema.rs`（错误码必须逐字一致）。\n'
} > "$SOURCE_MD"

echo "已同步 $REPO@$COMMIT ($SRC_PATH) sha256=$SHA"
