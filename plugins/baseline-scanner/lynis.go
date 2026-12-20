// lynis.go — Lynis 兜底引擎（D1 决策：SSG 缺失或过老的系统落 Lynis；
// 纯 shell 零依赖，scripts/fetch-lynis.sh 锁版本捆绑，GPLv3 带声明）。
//
// 执行 = `lynis audit system --quick --report-file <cache>/lynis-report.dat
// --logfile <cache>/lynis.log`（cwd 必须在 lynis 安装目录——include/db 相对
// 路径解析）。发现有 warning 时 lynis 以非 0 退出：属正常完成，继续解析
// report；超时之外不因退出码失败。解析 report.dat 的 warning[]/suggestion[]
// 条目：warning→HIGH、suggestion→MEDIUM，category 取测试编号前缀。
package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// lynisEngine 引擎标识（与控制面 engine 白名单一致）。
const lynisEngine = "lynis"

// probeLynis 探测 lynis 引擎：捆绑二进制存在即认为可用（执行期真实错误
// 由 runLynis 结构化返回）。
func probeLynis(lynisPath string) bool {
	_, err := os.Stat(lynisPath)
	return err == nil
}

// runLynis 执行一轮审计并解析 report 文件。lynis 退出码语义：0=无 warning、
// 1=有 warning（且 --quick 非交互）、其它=配置/环境错误（仍尽力解析 report，
// 有内容就回收）。
func runLynis(ctx context.Context, lynisPath, cacheDir string, timeout time.Duration) ([]BaselineFinding, error) {
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("ensure cache dir: %w", err)
	}
	reportFile := filepath.Join(cacheDir, "lynis-report.dat")
	logFile := filepath.Join(cacheDir, "lynis.log")

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, lynisPath, "audit", "system",
		"--quick", "--no-colors", "--noplugins",
		"--report-file", reportFile, "--logfile", logFile)
	cmd.Dir = filepath.Dir(lynisPath)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		// 超时/上下文取消原样上抛；普通退出码继续解析（lynis 有 warning 即非 0）。
		if ctxErr := runCtx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("lynis audit interrupted: %w", ctxErr)
		}
		if _, statErr := os.Stat(reportFile); statErr != nil {
			return nil, fmt.Errorf("lynis audit failed and no report: %w; stderr: %s",
				err, tailRunes(stderr.String(), 400))
		}
	}
	data, err := os.ReadFile(reportFile)
	if err != nil {
		return nil, fmt.Errorf("read lynis report: %w", err)
	}
	return parseLynisReport(data), nil
}

// parseLynisReport 解析 lynis report.dat（真机格式以 3.1.7 CentOS 7 实跑
// 校准）：
//
//	warning[]=TEST-ID|文本|影响|建议|    → severity HIGH
//	suggestion[]=TEST-ID|文本|影响|建议| → severity MEDIUM
//
// 即 ID 在首段，文本第二段，其后的非空段取首个非 "-" 者作修复建议
// （KRNL-6000 实例：第 4 段为 skip-test 指引）。同 (id,title) 去重；
// category 取测试编号前缀（AUTH/SHLL/…）。
func parseLynisReport(data []byte) []BaselineFinding {
	var findings []BaselineFinding
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		kind, rest, ok := strings.Cut(line, "[]=")
		if !ok {
			continue
		}
		var sev string
		switch kind {
		case "warning":
			sev = sevHigh
		case "suggestion":
			sev = sevMedium
		default:
			continue
		}
		fields := strings.SplitN(rest, "|", 5)
		if len(fields) < 2 {
			continue
		}
		testID := strings.TrimSpace(fields[0])
		text := strings.TrimSpace(fields[1])
		if testID == "" {
			continue
		}
		solution := ""
		for _, seg := range fields[2:] {
			seg = strings.TrimSpace(seg)
			if seg != "" && seg != "-" {
				solution = seg
				break
			}
		}
		dedupKey := testID + "\x00" + text
		if seen[dedupKey] {
			continue
		}
		seen[dedupKey] = true
		category, _, _ := strings.Cut(testID, "-")
		findings = append(findings, BaselineFinding{
			BaselineID:  testID,
			Title:       firstNonEmpty(text, testID),
			Severity:    sev,
			Engine:      lynisEngine,
			Remediation: solution,
			Category:    category,
		})
	}
	return findings
}
