#!/usr/bin/env bash
# reconcile-readme.sh —— 用探针注册表重新渲染 README 的 progress-json 进度块
# （manage-agent#50：能力清单单一真相源 = internal/features 探针注册表，
# README 进度由 internal/readmecheck 对账，CI 判漂移即红）。
#
# 用法：
#   scripts/reconcile-readme.sh          # 渲染并回写 README（等价 go test -update）
#   scripts/reconcile-readme.sh --check  # 只校验不回写（CI / 提交前自检）
set -euo pipefail

cd "$(dirname "$0")/.."

args=(-run TestREADMEProgressMatchesRegistry -count=1)
if [[ "${1:-}" != "--check" ]]; then
  args+=(-update)
fi

exec go test "${args[@]}" ./internal/readmecheck/
