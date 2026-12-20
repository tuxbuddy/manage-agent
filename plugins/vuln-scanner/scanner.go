// scanner.go — trivy fs 扫描与结果解析（manage-agent#123）。
//
// v1 扫描面 = fs 模式（语言依赖清单：go.sum / package-lock.json /
// requirements.txt / poetry.lock 等，由 scan_roots 显式声明）；容器镜像
// 模式需要容器运行时访问决策，留后续迭代。
//
// 漏洞库生命周期：cache_dir 里的 trivy.db 超过 db_refresh_hours → 下一次
// 扫描先 `trivy image --download-db-only` 刷新（需外网）；失败且已有旧库
// 则用旧库继续（发现数可能偏少，日志如实标注 stale）。扫描统一
// --skip-db-update，多根共享一次库加载。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// trivyFinding 是解析后的一条发现（控制面 data_type=44 契约字段）。
type trivyFinding struct {
	VulnerabilityID  string `json:"vulnerability_id"`
	CVEID            string `json:"cve_id,omitempty"`
	PackageName      string `json:"package_name"`
	InstalledVersion string `json:"installed_version"`
	FixedVersion     string `json:"fixed_version,omitempty"`
	Severity         string `json:"severity"`
	Ecosystem        string `json:"ecosystem,omitempty"`
	Title            string `json:"title,omitempty"`
}

// trivyReport 是 trivy --format json 的裁剪模型（只取 Vulns 字段）。
type trivyReport struct {
	Results []struct {
		Target string `json:"Target"`
		Vulns  []trivyVulnItem
	}
}

type trivyVulnItem struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Severity         string `json:"Severity"`
	Title            string `json:"Title"`
}

// scanResult 一次扫描根的结果。
type scanResult struct {
	Root        string
	Findings    []trivyFinding
	Truncated   bool
	Unsupported string
}

// dbFresh 判断漏洞库缓存是否在刷新周期内（不存在视为不新鲜）。
func dbFresh(cacheDir string, refreshHours int, now time.Time) bool {
	dbPath := filepath.Join(cacheDir, "db", "trivy.db")
	info, err := os.Stat(dbPath)
	if err != nil {
		return false
	}
	return now.Sub(info.ModTime()) < time.Duration(refreshHours)*time.Hour
}

// refreshDB 刷新 trivy 漏洞库（外网）；返回是否拿到了可用库（刷新成功
// 或旧库仍存在）。
func refreshDB(ctx context.Context, trivyPath, cacheDir string, timeout time.Duration,
	log func(msg string, args ...any),
) bool {
	refreshCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(refreshCtx, trivyPath, "image", "--download-db-only",
		"--cache-dir", cacheDir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if dbFresh(cacheDir, 1, time.Now().Add(-24*time.Hour)) || cacheExists(cacheDir) {
			log("trivy db refresh failed, using stale cache", "err", err.Error(),
				"output", truncateOut(string(out)))
			return true
		}
		log("trivy db refresh failed and no cache available", "err", err.Error(),
			"output", truncateOut(string(out)))
		return false
	}
	return true
}

func cacheExists(cacheDir string) bool {
	_, err := os.Stat(filepath.Join(cacheDir, "db", "trivy.db"))
	return err == nil
}

func truncateOut(s string) string {
	if len(s) > 512 {
		return s[:512]
	}
	return s
}

// scanRoot 对一个扫描根执行 trivy fs 扫描并解析发现。
func scanRoot(ctx context.Context, trivyPath, cacheDir, root string, timeout time.Duration,
	maxFindings int,
) (*scanResult, error) {
	scanCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(scanCtx, trivyPath, "fs", "--format", "json",
		"--scanners", "vuln", "--skip-db-update", "--cache-dir", cacheDir, root)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		// 目标目录无清单文件时 trivy 以非零退出并输出说明——按 unsupported
		// 处理（不伪造扫描）。说明走 stderr，stdout 不掺错。
		msg := strings.ToLower(stderr.String())
		if strings.Contains(msg, "no config file") || strings.Contains(msg, "no dependency") ||
			strings.Contains(msg, "no lockfile") || strings.Contains(msg, "error in dependency") {
			return &scanResult{Root: root, Unsupported: "no lockfile in root"}, nil
		}
		return nil, fmt.Errorf("trivy fs %s: %w: %s", root, err, truncateOut(stderr.String()))
	}
	var report trivyReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		return nil, fmt.Errorf("parse trivy output for %s: %w", root, err)
	}
	result := &scanResult{Root: root}
	for i := range report.Results {
		for _, item := range report.Results[i].Vulns {
			if item.VulnerabilityID == "" || item.PkgName == "" || item.InstalledVersion == "" {
				continue
			}
			if len(result.Findings) >= maxFindings {
				result.Truncated = true
				return result, nil
			}
			result.Findings = append(result.Findings, trivyFinding{
				VulnerabilityID:  item.VulnerabilityID,
				CVEID:            cveOf(item.VulnerabilityID),
				PackageName:      item.PkgName,
				InstalledVersion: item.InstalledVersion,
				FixedVersion:     strings.TrimSpace(item.FixedVersion),
				Severity:         item.Severity,
				Ecosystem:        root,
				Title:            strings.TrimSpace(item.Title),
			})
		}
	}
	return result, nil
}

// cveOf 取漏洞 ID 里的 CVE 别名（trivy 的 VulnerabilityID 可能是
// GHSA/CVE，控制面 CVEID 字段要 CVE-*）。
func cveOf(id string) string {
	if strings.HasPrefix(id, "CVE-") {
		return id
	}
	return ""
}
