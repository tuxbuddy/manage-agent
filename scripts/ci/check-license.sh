#!/usr/bin/env bash
# check-license.sh — README 许可证声明与仓内 LICENSE / NOTICE 一致性门禁。
#
# 背景：ADR-0001（2026-12-24）确定 manage 套件统一 GPL-2.0-only；LICENSE-AUDIT §8
# 要求「README 的 License 声明与仓内文件一致性检查进 CI」。本脚本为各仓共用逻辑，
# 逐仓自带副本，不跨仓依赖；bash 3.2 兼容，无外部依赖。
#
# 检查项（任一不满足即非零退出）：
#   1. 根 LICENSE 存在且为 GNU GPL v2.0 全文；
#   2. 根 NOTICE 存在且含 SPDX-License-Identifier: GPL-2.0-only 与 GPL v2 声明；
#   3. README.md（及存在的 README-zh_CN.md）含「## 许可证 / ## 许可 / ## License」章节：
#      章节内声明 GPL-2.0-only、以相对链接指向 ./LICENSE 与 ./NOTICE、所有相对
#      链接目标真实存在，且不残留 Apache-2.0 / Apache License 声明；
#   4. 若存在 THIRD-PARTY-NOTICES.md：README 许可章节须指向它，且其中列出
#      TDesign 与 MIT；
#   5. 若根 package.json 存在：license 字段须为 GPL-2.0-only。
#
# 用法：bash scripts/ci/check-license.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"

FAIL=0
err() { echo "✗ $*" >&2; FAIL=1; }

# 取 README 的「## 许可证」/「## License」章节正文（到下一个二级标题为止）。
section_of() {
    awk '
        /^## / {
            if (insec) exit
            if ($0 ~ /^## (许可证|许可|License)[[:space:]]*$/) { insec = 1; next }
        }
        insec { print }
    ' "$1"
}

# 1) LICENSE 全文
if [ ! -s LICENSE ]; then
    err "缺少根 LICENSE（应为 GNU GPL v2.0 全文）"
else
    grep -q "GNU GENERAL PUBLIC LICENSE" LICENSE || err "LICENSE 不是 GNU GPL 全文（缺少 'GNU GENERAL PUBLIC LICENSE'）"
    grep -q "Version 2, June 1991" LICENSE || err "LICENSE 不是 GPL v2 全文（缺少 'Version 2, June 1991'）"
fi

# 2) NOTICE 声明
if [ ! -s NOTICE ]; then
    err "缺少根 NOTICE（应含 SPDX-License-Identifier: GPL-2.0-only 与归属声明）"
else
    grep -q "SPDX-License-Identifier: GPL-2.0-only" NOTICE || err "NOTICE 缺少 'SPDX-License-Identifier: GPL-2.0-only'"
    grep -q "GNU General Public License version 2" NOTICE || err "NOTICE 缺少 'GNU General Public License version 2' 声明"
fi

# 3) README（及随仓附带的中文 README，如果存在）
READMES=()
if [ -f README.md ]; then READMES+=(README.md); fi
if [ -f README-zh_CN.md ]; then READMES+=(README-zh_CN.md); fi
if [ "${#READMES[@]}" -eq 0 ]; then
    err "缺少 README.md"
fi

for rm in "${READMES[@]}"; do
    sec="$(section_of "$rm")"
    if [ -z "$sec" ]; then
        err "$rm 缺少「## 许可证 / ## 许可 / ## License」章节"
        continue
    fi
    printf '%s\n' "$sec" | grep -q "GPL-2.0-only" || err "$rm 许可证章节未声明 GPL-2.0-only"
    printf '%s\n' "$sec" | grep -qF '](./LICENSE)' || err "$rm 许可证章节未以相对链接指向 ./LICENSE"
    printf '%s\n' "$sec" | grep -qF '](./NOTICE)' || err "$rm 许可证章节未以相对链接指向 ./NOTICE"
    if printf '%s\n' "$sec" | grep -Eq 'Apache-2\.0|Apache License'; then
        err "$rm 许可证章节仍残留 Apache 许可声明"
    fi
    if [ -f THIRD-PARTY-NOTICES.md ]; then
        printf '%s\n' "$sec" | grep -qF '](./THIRD-PARTY-NOTICES.md)' || err "$rm 许可证章节未以相对链接指向 ./THIRD-PARTY-NOTICES.md"
    fi
    # 章节内所有相对链接必须指向真实存在的文件
    links="$(printf '%s\n' "$sec" | grep -oE '\]\(\.\.?/[^)#]+\)' | sed -E 's/^\]\(//; s/\)$//' || true)"
    while IFS= read -r target; do
        if [ -z "$target" ]; then continue; fi
        if [ ! -e "$target" ]; then
            err "$rm 许可证章节的相对链接指向不存在的文件：$target"
        fi
    done <<< "$links"
done

# 4) 第三方声明文件（如存在）
if [ -f THIRD-PARTY-NOTICES.md ]; then
    grep -q "TDesign" THIRD-PARTY-NOTICES.md || err "THIRD-PARTY-NOTICES.md 未列出 TDesign 第三方声明"
    grep -qi "MIT" THIRD-PARTY-NOTICES.md || err "THIRD-PARTY-NOTICES.md 缺少 MIT 许可文本"
fi

# 5) 根 package.json 的 license 字段（如存在）
if [ -f package.json ]; then
    if ! grep -Eq '"license"[[:space:]]*:[[:space:]]*"GPL-2.0-only"' package.json; then
        err "package.json 的 license 字段不是 GPL-2.0-only"
    fi
fi

if [ "$FAIL" -ne 0 ]; then
    echo "check-license: 失败（README 许可证声明与仓内 LICENSE / NOTICE 不一致）" >&2
    exit 1
fi
echo "✓ check-license: README 许可声明与 LICENSE / NOTICE 一致（GPL-2.0-only）"
