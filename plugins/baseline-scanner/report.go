// report.go — 基线发现批次编码与推送（data_type=45，照 vuln-scanner 44 /
// relay 审计 43 先例；控制面 typed.go 白名单同步登记 45）。
//
// 编码 = zlib(proto PluginData{Name, Version, DataType:45, Data:[[batch json]]})，
// 经 sdk.Push 走 agent 的 chan.sock → 控制面 plugin-data → typed 分流 →
// baseline 域按 agent 对账入库。
//
// 分帧：单帧压缩后不得超过 sdk.MaxDataLen（200KiB）；按发现数切片后仍超限
// 则继续对半分（zlib 压缩率不定，最坏退到单条一帧）。任何一帧失败即终止
// 本轮（控制面对账以「最新完整批次」为准，半批上报会误判 resolved）。
package main

import (
	"bytes"
	"compress/zlib"
	"encoding/json"
	"fmt"

	"github.com/tuxbuddy/manage-agent/plugins/protocol/agent"
	"github.com/tuxbuddy/manage-agent/plugins/sdk"
	"google.golang.org/protobuf/proto"
)

// baselineScanDataType 与控制面 plugindata.DataTypeBaselineFinding 一致（45）。
const baselineScanDataType = 45

// attrEngineKey 是 PluginData.Attr 里标记本轮扫描引擎的键：控制面按
// (agent, baseline_id, engine) 对账，空批次（扫描全过）靠它圈定清空范围。
const attrEngineKey = "engine"

// encodeBaselineFindings 把一批发现编码为一个可推送帧（attr 携带本轮引擎）。
func encodeBaselineFindings(pluginName, version, engine string, findings []BaselineFinding) ([]byte, error) {
	body, err := json.Marshal(findings)
	if err != nil {
		return nil, fmt.Errorf("marshal findings: %w", err)
	}
	pd := &agent.PluginData{
		Name:     pluginName,
		Version:  version,
		DataType: baselineScanDataType,
		Attr:     map[string]string{attrEngineKey: engine},
		Data:     [][]byte{body},
	}
	raw, err := proto.Marshal(pd)
	if err != nil {
		return nil, fmt.Errorf("marshal plugin data: %w", err)
	}
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(raw); err != nil {
		return nil, fmt.Errorf("zlib write: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("zlib close: %w", err)
	}
	return buf.Bytes(), nil
}

// pushBaselineFindings 分帧推送全量发现；返回推送帧数。任何一帧失败即返回
// 错误（等待下一轮全量重扫，不重试后半批——控制面按「最新完整批次」对账）。
// 零发现也推一帧空批次（[]）：「扫描执行且全过」是控制面对账的有效输入，
// 否则整改完成的旧发现永远无法 resolved。
func pushBaselineFindings(pluginName, version, engine string, findings []BaselineFinding,
	push func(pluginName string, data []byte) error,
) (int, error) {
	if len(findings) == 0 {
		frame, err := encodeBaselineFindings(pluginName, version, engine, findings)
		if err != nil {
			return 0, err
		}
		if err := push(pluginName, frame); err != nil {
			return 0, fmt.Errorf("push empty batch frame: %w", err)
		}
		return 1, nil
	}
	chunk := len(findings)
	for start := 0; start < len(findings); {
		end := start + chunk
		if end > len(findings) {
			end = len(findings)
		}
		frame, err := encodeBaselineFindings(pluginName, version, engine, findings[start:end])
		if err != nil {
			return 0, err
		}
		if len(frame) > sdk.MaxDataLen {
			if chunk == 1 {
				return 0, fmt.Errorf("single finding frame exceeds %d bytes", sdk.MaxDataLen)
			}
			// 压缩后仍超限：对半再切，重试当前起点。
			chunk /= 2
			continue
		}
		if err := push(pluginName, frame); err != nil {
			return 0, fmt.Errorf("push findings frame (items=%d): %w", end-start, err)
		}
		start = end
	}
	return (len(findings) + chunk - 1) / chunk, nil
}
