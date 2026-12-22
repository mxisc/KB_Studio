package httpapi

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"kbgo/internal/modelprovider"
	"kbgo/internal/store"
)

var modelCatalogClient = &http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func (a *API) modelProviders(w http.ResponseWriter, r *http.Request, _ store.Client) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"providers": modelprovider.Catalog()})
}

func (a *API) modelList(w http.ResponseWriter, r *http.Request, _ store.Client) {
	w.Header().Set("Cache-Control", "no-store")
	defer r.Body.Close()
	var input struct {
		Provider string `json:"provider"`
		Purpose  string `json:"purpose"`
		APIKey   string `json:"api_key,omitempty"`
	}
	if decodeStrict(w, r, &input) != nil || len(input.APIKey) > 8192 || strings.ContainsAny(input.APIKey, "\r\n") {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "模型查询参数无效")
		return
	}
	p, ok := modelprovider.Lookup(input.Provider)
	models := p.Models(input.Purpose)
	if !ok || len(models) == 0 {
		writeError(w, http.StatusBadRequest, "INVALID_ARGUMENT", "厂商不支持此用途")
		return
	}
	key := input.APIKey
	if key == "" {
		// Never send a saved key to a newly selected, different vendor.
		state := a.runtime.Current()
		switch input.Purpose {
		case "embedding":
			if state.Config.Embedding.Provider == p.ID {
				key = state.Secrets.EmbeddingAPIKey
			}
		}
	}
	source := "builtin"
	if endpoint := p.ModelsURL(input.Purpose); endpoint != "" && key != "" {
		req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, endpoint, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+key)
			if rows := fetchProviderModels(req, p, input.Purpose); len(rows) > 0 {
				models, source = rows, "remote"
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"provider": p.ID, "purpose": input.Purpose, "models": models, "source": source})
}

func fetchProviderModels(req *http.Request, p modelprovider.Provider, purpose string) []string {
	resp, err := modelCatalogClient.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, (2<<20)+1))
	if err != nil || len(raw) > 2<<20 {
		return nil
	}
	var result struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &result) != nil || len(result.Data) > 10000 {
		return nil
	}
	var models []string
	for _, item := range result.Data {
		if p.AcceptModel(purpose, item.ID) {
			models = append(models, item.ID)
		}
	}
	slices.Sort(models)
	return slices.Compact(models)
}
