package config

import (
	"bytes"
	"encoding/json"
	"errors"

	"kbgo/internal/memory"
	"kbgo/internal/modelprovider"
)

func (m *Memory) UnmarshalJSON(data []byte) error {
	type current Memory
	var value current
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return err
	}
	*m = Memory(value)
	return nil
}

type Memory struct {
	Rules MemoryRules `toml:"rules" json:"rules"`
}

type MemoryRules struct {
	Whitespace string `toml:"whitespace" json:"whitespace"`
}

func (m MemoryRules) Mode() string {
	if m.Whitespace == "" {
		return "compact"
	}
	return m.Whitespace
}

func DefaultMemory() Memory {
	return Memory{Rules: MemoryRules{Whitespace: "compact"}}
}

func (m Memory) Validate() error {
	if m.Rules.Mode() != "compact" && m.Rules.Mode() != "original" {
		return errors.New("invalid rule whitespace mode")
	}
	return nil
}

// NormalizeModels derives managed transports from the selected vendor.
func (cfg *Config) NormalizeModels() {
	if p, ok := modelprovider.Lookup(cfg.Embedding.Provider); ok {
		cfg.Embedding.BaseURL = p.BaseURL
		cfg.Embedding.Endpoint = memory.EndpointRef{EndpointID: memory.ID(modelprovider.EndpointID(p.ID, "embedding")), Revision: 1}
	}
}
