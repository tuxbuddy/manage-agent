package httpreport

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// State 是 agent 持久化的控制面身份。
type State struct {
	AgentID    uint64 `json:"agent_id"`
	AgentToken string `json:"agent_token"`
}

// LoadState 读取持久化身份，供外部装配使用（例如自升级事件补报）。
// cfgStateFile 为空时回退 <data_dir>/http-agent-state.json；文件不存在返回 (nil, nil)。
func LoadState(cfgStateFile, dataDir string) (*State, error) {
	return loadState(resolveStatePath(cfgStateFile, dataDir))
}

func resolveStatePath(cfgStateFile, dataDir string) string {
	if path := strings.TrimSpace(cfgStateFile); path != "" {
		return path
	}
	return filepath.Join(dataDir, "http-agent-state.json")
}

func loadState(path string) (*State, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var state State
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("parse state %s: %w", path, err)
	}
	return &state, nil
}

func saveState(path string, state State) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".state-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		_ = os.Remove(name)
		return err
	}
	return os.Rename(name, path)
}
