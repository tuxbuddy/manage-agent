package readmecheck

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// update 允许 `go test -run TestREADME -update` 用注册表渲染结果重写
// README 的 progress-json 块（勾选状态与能力表仍需人工对账——证据文件
// 存在性会随实现变化，-update 只重写机器块，不掩盖人工条目的漂移）。
var update = flag.Bool("update", false, "用探针注册表渲染结果重写 README 的 progress-json 块")

// readmePath 定位被对账的 README（相对仓根）。
func readmePath(t *testing.T) (root, path string) {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err = FindRepoRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	return root, filepath.Join(root, READMERelPath)
}

// TestREADMEProgressMatchesRegistry 是 #50 的自动对账门禁：
// README 的 progress-json 块必须与探针注册表渲染结果一致，进度勾选必须与
// 实现证据一致，能力表必须覆盖注册表用到的全部检查项。CI 判漂移即红。
func TestREADMEProgressMatchesRegistry(t *testing.T) {
	root, rpath := readmePath(t)
	readme, err := os.ReadFile(rpath)
	if err != nil {
		t.Fatalf("读取 README: %v", err)
	}
	expected, err := Render(root)
	if err != nil {
		t.Fatalf("渲染期望进度块: %v", err)
	}

	actual, ok := ExtractBlock(readme)
	if !ok {
		if !*update {
			t.Fatalf("README 缺少 ```%s 围栏块；运行 go test -run TestREADME -update 补齐", Fence)
		}
		updated, err := ReplaceBlock(readme, expected)
		if err != nil {
			t.Fatalf("插入进度块: %v", err)
		}
		if err := os.WriteFile(rpath, updated, 0o644); err != nil {
			t.Fatalf("回写 README: %v", err)
		}
		t.Logf("已插入 progress-json 块: %s", rpath)
		readme = updated
		actual, ok = ExtractBlock(readme)
		if !ok {
			t.Fatal("插入后仍无法提取 progress-json 块")
		}
	} else if !bytes.Equal(actual, expected) {
		if !*update {
			t.Fatalf("README progress-json 块与探针注册表漂移（运行 go test -run TestREADME -update 重新渲染）。\n--- README ---\n%s\n--- 注册表 ---\n%s", actual, expected)
		}
		updated, err := ReplaceBlock(readme, expected)
		if err != nil {
			t.Fatalf("替换进度块: %v", err)
		}
		if err := os.WriteFile(rpath, updated, 0o644); err != nil {
			t.Fatalf("回写 README: %v", err)
		}
		t.Logf("已重写 progress-json 块: %s", rpath)
		readme = updated
	}

	checkCheckboxes(t, readme)
	checkCapabilityTable(t, readme)
}

// checkCheckboxes 校验 README 进度列表的勾选状态与实现证据一致：
//   - 注册表探针的 issue 必须标 [x]（进了注册表 = 已实现）；
//   - 平台项（#7/#8/...）的勾选必须与证据文件存在性一致：
//     证据在 → 必须 [x]；证据不在 → 必须 [ ]（不许谎报已落地）。
func checkCheckboxes(t *testing.T, readme []byte) {
	t.Helper()
	text := string(readme)

	// 注册表探针 → issue 必须 [x]。
	checked := func(issue int) (bool, bool) { // (出现了勾选行, 勾了吗)
		re := regexp.MustCompile(`(?m)^-\s*\[([ x])\]\s*\**#` + fmt.Sprint(issue) + `(\D|$)`)
		m := re.FindStringSubmatch(text)
		if m == nil {
			return false, false
		}
		return true, m[1] == "x"
	}

	// 反向：进度列表里每个 [ ] 行的 issue 都必须有对应的 pending 平台项
	// 或注册表外的人工条目——注册表探针与证据齐全的平台项不得标 [ ]。
	pendingRe := regexp.MustCompile(`(?m)^-\s*\[ \]\s*\**#(\d+)`)

	for _, p := range mustProbes(t) {
		seen, x := checked(p.Issue)
		if !seen {
			t.Errorf("README 进度列表缺少探针 %s 的 #%d 条目", p.Name, p.Issue)
			continue
		}
		if !x {
			t.Errorf("探针 %s（注册表已含 = 已实现）的进度条目 #%d 未标 [x]", p.Name, p.Issue)
		}
	}

	// 平台项：证据存在性 ↔ 勾选状态。
	for _, it := range PlatformItems {
		seen, x := checked(it.Issue)
		evidence := filepath.Join(repoRootOf(t), it.Evidence)
		_, err := os.Stat(evidence)
		implemented := err == nil
		if !seen {
			t.Errorf("README 进度列表缺少平台项 #%d（%s）条目", it.Issue, it.Title)
			continue
		}
		if implemented && !x {
			t.Errorf("平台项 #%d（%s）已有实现证据 %s，README 却标 [ ]（进度滞后于实现）", it.Issue, it.Title, it.Evidence)
		}
		if !implemented && x {
			t.Errorf("平台项 #%d（%s）的证据文件 %s 不存在，README 却标 [x]（进度超前于实现，谎报）", it.Issue, it.Title, it.Evidence)
		}
	}

	// [ ] 行必须能被 PlatformItems 中 status=pending 的项解释；
	// 证据齐全却被标 [ ] 的已在上面报错，这里拦「未登记的 [ ] 条目」。
	pendingIssues := map[int]bool{}
	for _, m := range pendingRe.FindAllStringSubmatch(text, -1) {
		var n int
		if _, err := fmt.Sscanf(m[1], "%d", &n); err != nil {
			continue
		}
		pendingIssues[n] = true
	}
	for _, it := range PlatformItems {
		if _, err := os.Stat(filepath.Join(repoRootOf(t), it.Evidence)); err == nil {
			if pendingIssues[it.Issue] {
				// 已在上面 implemented&&!x 分支报错，这里跳过避免重复。
				delete(pendingIssues, it.Issue)
			}
		}
	}
	// 注册表探针 issue 也不允许 [ ]。
	probeIssues := map[int]bool{}
	for _, p := range mustProbes(t) {
		probeIssues[p.Issue] = true
	}
	for n := range pendingIssues {
		if probeIssues[n] {
			t.Errorf("注册表探针 #%d 在 README 标 [ ]（注册表含 = 已实现）", n)
		}
	}
}

// checkCapabilityTable 校验 README「能力探测项」表覆盖注册表用到的全部
// 检查项（新增检查项时表漏行 = 漂移）。
func checkCapabilityTable(t *testing.T, readme []byte) {
	t.Helper()
	// 只看「能力探测项」到下一个 ## 标题之间的表格。
	re := regexp.MustCompile(`(?s)## 能力探测项\n(.*?)(\n## )`)
	m := re.FindSubmatch(readme)
	if m == nil {
		t.Error("README 缺少「## 能力探测项」章节")
		return
	}
	section := string(m[1])
	for _, name := range CapabilityCheckOrder {
		if !strings.Contains(section, "`"+name+"`") {
			t.Errorf("能力探测项表缺少检查项 %q（注册表/Detector 实际产出该项）", name)
		}
	}
}

// mustProbes 返回注册表渲染出的探针条目（失败即 Fatal）。
func mustProbes(t *testing.T) []ProbeEntry {
	t.Helper()
	root := repoRootOf(t)
	buf, err := Render(root)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	var doc Progress
	if err := json.Unmarshal(buf, &doc); err != nil {
		t.Fatalf("解析渲染结果: %v", err)
	}
	return doc.Probes
}

var repoRootCache string

func repoRootOf(t *testing.T) string {
	t.Helper()
	if repoRootCache != "" {
		return repoRootCache
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	root, err := FindRepoRoot(wd)
	if err != nil {
		t.Fatal(err)
	}
	repoRootCache = root
	return root
}
