package reclaim

import (
	"os"
	"regexp"
	"strconv"
	"strings"
)

// readTracefsFile 读取 tracefs 下的相对路径文件；按标准挂载点顺序尝试，
// 全部失败返回空串（调用方据此降级并记录原因）。包级变量以便单测注入。
var readTracefsFile = func(rel string) string {
	for _, base := range []string{"/sys/kernel/tracing", "/sys/kernel/debug/tracing"} {
		b, err := os.ReadFile(base + "/" + rel)
		if err == nil {
			return string(b)
		}
	}
	return ""
}

// parseKernelVersion 从 uname -r 形态的版本串解析主/次版本号
// （如 "5.15.0-91-generic" → 5,15）。解析失败 ok=false。
func parseKernelVersion(release string) (major, minor int, ok bool) {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return 0, 0, false
	}
	minor, err = strconv.Atoi(parts[1])
	if err != nil {
		return 0, 0, false
	}
	return major, minor, true
}

// reasonPairRe 从 tracefs format 文本的 print fmt 行提取 __print_symbolic
// 表项：{ <枚举宏或数值表达式>, "名称" }。内核在 format 文件里原样保留
// 枚举宏名，因此表项顺序（即枚举声明顺序）是唯一可靠的内核自述信息。
var reasonPairRe = regexp.MustCompile(`\{[^{}]*,\s*"([^"]+)"\s*\}`)

// parseDropReasonFormat 提取 format 文本里按声明顺序排列的 reason 名称表。
// print fmt 是 format 文件的最后一节且常跨多行（__print_symbolic 表折行），
// 因此从 "print fmt:" 起扫描到文本末尾；找不到时返回 nil。
func parseDropReasonFormat(formatText string) []string {
	if formatText == "" {
		return nil
	}
	idx := strings.Index(formatText, "print fmt:")
	if idx < 0 {
		return nil
	}
	fmtRegion := formatText[idx:]
	matches := reasonPairRe.FindAllStringSubmatch(fmtRegion, -1)
	if len(matches) == 0 {
		return nil
	}
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		out = append(out, m[1])
	}
	return out
}

// buildReasonTable 把按声明顺序的 reason 名称表锚定为数值映射。
//
// 锚定规则（全部来自内核源码事实，无猜测填充）：
//   - 枚举值从 0 起连续递增，TP_printk 的 __print_symbolic 表按声明顺序
//     列出全部（或从某个起点起的全部）原因；
//   - 表首若为 "NOT_DROPPED_YET"（5.17–6.0，SKB_NOT_DROPPED_YET=0），则
//     表项 i 的值即 i；
//   - 否则表首为 "NOT_SPECIFIED"：5.17–6.0 中它取值 1（前面还有
//     SKB_NOT_DROPPED_YET=0），6.1+ 起枚举去掉 SKB_NOT_DROPPED_YET、
//     NOT_SPECIFIED=0，按内核版本取锚。
//
// 任一锚点不满足（表为空、无已知锚名、版本不可判定）返回 nil——调用方
// 将如实输出十进制 reason 码，绝不按猜测的编号映射名称。
func buildReasonTable(names []string, major, minor int) map[uint32]string {
	if len(names) == 0 {
		return nil
	}
	base := -1
	if names[0] == "NOT_DROPPED_YET" {
		base = 0
	} else if names[0] == "NOT_SPECIFIED" {
		if major > 6 || (major == 6 && minor >= 1) {
			base = 0 // 6.1+：NOT_SPECIFIED 即枚举起点 0
		} else if major >= 5 {
			base = 1 // 5.17–6.0：NOT_SPECIFIED = 1（SKB_NOT_DROPPED_YET = 0）
		}
	}
	if base < 0 {
		return nil
	}
	out := make(map[uint32]string, len(names))
	for i, n := range names {
		v := base + i
		if v < 0 || v > 0x7FFF {
			continue
		}
		if _, dup := out[uint32(v)]; dup {
			return nil // 表自相矛盾（不应发生）：整体放弃，宁缺毋滥
		}
		out[uint32(v)] = n
	}
	return out
}
