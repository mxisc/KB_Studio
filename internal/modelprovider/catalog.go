// Package modelprovider owns the built-in vendor transports and model defaults.
package modelprovider

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
)

type Provider struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	BaseURL          string   `json:"base_url"`
	EmbeddingModels  []string `json:"embedding_models"`
	DynamicEmbedding bool     `json:"dynamic_embedding"`
}

var catalog = []Provider{
	{ID: "openai", Name: "OpenAI", BaseURL: "https://api.openai.com/v1",
		EmbeddingModels:  []string{"text-embedding-3-small", "text-embedding-3-large", "text-embedding-ada-002"},
		DynamicEmbedding: true},
	{ID: "siliconflow", Name: "硅基流动", BaseURL: "https://api.siliconflow.cn/v1",
		EmbeddingModels: []string{"BAAI/bge-m3", "BAAI/bge-large-zh-v1.5", "BAAI/bge-large-en-v1.5",
			"Qwen/Qwen3-Embedding-0.6B", "Qwen/Qwen3-Embedding-4B", "Qwen/Qwen3-Embedding-8B"},
		DynamicEmbedding: true},
}

func Catalog() []Provider {
	result := make([]Provider, len(catalog))
	for i, p := range catalog {
		p.EmbeddingModels = append([]string{}, p.EmbeddingModels...)
		result[i] = p
	}
	return result
}

func Lookup(id string) (Provider, bool) {
	for _, p := range Catalog() {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

func (p Provider) Models(purpose string) []string {
	if purpose == "embedding" {
		return slices.Clone(p.EmbeddingModels)
	}
	return nil
}

func (p Provider) ModelsURL(purpose string) string {
	if len(p.Models(purpose)) == 0 {
		return ""
	}
	if !p.DynamicEmbedding {
		return ""
	}
	url := p.BaseURL + "/models"
	if p.ID == "siliconflow" {
		url += "?sub_type=embedding"
	}
	return url
}

// EndpointID identifies a fixed vendor and purpose, never an entered URL.
func EndpointID(provider, purpose string) string {
	sum := sha256.Sum256([]byte("kb-studio-model-provider-v1:" + provider + ":" + purpose))
	sum[6] = (sum[6] & 15) | 64
	sum[8] = (sum[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func ValidModel(id string) bool {
	if id == "" || len(id) > 256 {
		return false
	}
	for _, c := range id {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_./:", c)) {
			return false
		}
	}
	return true
}

func (p Provider) AcceptModel(purpose, id string) bool {
	if !ValidModel(id) || len(p.Models(purpose)) == 0 {
		return false
	}
	if p.ID != "openai" {
		return true // SiliconFlow's subtype query is already authoritative.
	}
	return strings.HasPrefix(id, "text-embedding-")
}
