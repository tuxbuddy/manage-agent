// findings.go — 基线发现的数据契约（安全防护 epic 一期，TuxBuddy#35 /
// manage-agent#126）。与控制面 plugindata.BaselinePluginFinding 字段一一
// 对应：required = baseline_id + title（缺失整批被拒），severity 由控制面
// 归一化（未知值 → UNKNOWN），engine 白名单校验 oscap|lynis。
//
// 只报不合规项（fail/warning/suggestion），合规项不上报——控制面按
// 「最新完整批次」对账，缺席即 resolved。
package main

// severity 取值与控制面 vuln 域同口径（CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN）；
// 基线扫描不产生 CRITICAL（配置类发现上限 HIGH）。
const (
	sevHigh    = "HIGH"
	sevMedium  = "MEDIUM"
	sevUnknown = "UNKNOWN"
)

// firstNonEmpty 返回首个非空串（展示字段兜底）。
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// BaselineFinding 是一条不合规基线项。
type BaselineFinding struct {
	// BaselineID 规则稳定标识（oscap = 去 xccdf_org.ssgproject.content_rule_
	// 前缀的规则 id；lynis = 测试编号如 AUTH-9283）。
	BaselineID string `json:"baseline_id"`
	// Title 人类可读描述（oscap 规则 title / lynis warning|suggestion 文本）。
	Title string `json:"title"`
	// Severity HIGH|MEDIUM|LOW|UNKNOWN（oscap 规则 severity 映射；
	// lynis warning→HIGH、suggestion→MEDIUM）。
	Severity string `json:"severity,omitempty"`
	// Engine oscap|lynis（控制面白名单校验；同机不同引擎的发现独立对账）。
	Engine string `json:"engine"`
	// Remediation 修复建议（oscap 规则 rationale；lynis 文本即建议）。
	Remediation string `json:"remediation,omitempty"`
	// Category 类别（lynis 测试前缀 AUTH/SHLL/…；oscap 留空）。
	Category string `json:"category,omitempty"`
}
