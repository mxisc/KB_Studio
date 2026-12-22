package embedding

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strings"
	"time"
)

type Embedder interface {
	Embed(context.Context, []string) ([][]float32, error)
}

type OpenAI struct {
	baseURL        string
	apiKey         string
	model          string
	dims           int
	client         *http.Client
	omitDimensions bool
}

func NewOpenAI(baseURL, apiKey, model string, dims int, omitDimensions bool) (*OpenAI, error) {
	if strings.TrimSpace(baseURL) == "" || apiKey == "" || model == "" || dims < 1 {
		return nil, fmt.Errorf("base URL, API key, model, and positive dimensions are required")
	}
	return &OpenAI{baseURL: strings.TrimRight(baseURL, "/"), apiKey: apiKey, model: model, dims: dims, omitDimensions: omitDimensions,
		client: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (e *OpenAI) Embed(ctx context.Context, input []string) ([][]float32, error) {
	if len(input) == 0 {
		return [][]float32{}, nil
	}
	chunks, err := splitInputs(input, chunkBytes(e.model))
	if err != nil {
		return nil, err
	}
	result := make([][]float32, len(input))
	sums := make([][]float64, len(input))
	counts := make([]int, len(input))
	for _, chunk := range chunks {
		counts[chunk.owner]++
	}
	// Bound each request to at most 16 chunks.
	batch := min(len(chunks), 16)
	if batch < 1 {
		batch = 1
	}
	for start := 0; start < len(chunks); start += batch {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		end := min(start+batch, len(chunks))
		texts := make([]string, end-start)
		for i, chunk := range chunks[start:end] {
			texts[i] = chunk.text
		}
		vectors, err := e.request(ctx, texts)
		if err != nil {
			return nil, err
		}
		for i, vector := range vectors {
			chunk := chunks[start+i]
			if counts[chunk.owner] == 1 {
				result[chunk.owner] = vector
				continue
			}
			if sums[chunk.owner] == nil {
				sums[chunk.owner] = make([]float64, e.dims)
			}
			var norm float64
			for _, value := range vector {
				norm += float64(value) * float64(value)
			}
			if norm == 0 {
				return nil, fmt.Errorf("embedding API returned a zero chunk vector")
			}
			weight := float64(len(chunk.text)) / math.Sqrt(norm)
			for j, value := range vector {
				sums[chunk.owner][j] += float64(value) * weight
			}
		}
	}
	for owner, sum := range sums {
		if sum == nil {
			continue
		}
		var norm float64
		for _, value := range sum {
			norm += value * value
		}
		if norm == 0 {
			return nil, fmt.Errorf("embedding chunks produced a zero aggregate vector")
		}
		norm = math.Sqrt(norm)
		result[owner] = make([]float32, e.dims)
		for j, value := range sum {
			result[owner][j] = float32(value / norm)
		}
	}
	return result, nil
}

func (e *OpenAI) request(ctx context.Context, input []string) ([][]float32, error) {
	payload := map[string]any{"input": input, "model": e.model}
	if !e.omitDimensions {
		payload["dimensions"] = e.dims
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.baseURL+"/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+e.apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("embedding request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, responseError(resp, e.apiKey)
	}
	var decoded struct {
		Data []struct {
			Embedding []float32 `json:"embedding"`
			Index     int       `json:"index"`
		} `json:"data"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&decoded); err != nil {
		return nil, fmt.Errorf("decode embedding response: %w", err)
	}
	result := make([][]float32, len(input))
	for _, item := range decoded.Data {
		if item.Index < 0 || item.Index >= len(result) || len(item.Embedding) != e.dims {
			return nil, fmt.Errorf("embedding API returned invalid vector dimensions or index")
		}
		if result[item.Index] != nil {
			return nil, fmt.Errorf("embedding API returned duplicate index")
		}
		for _, number := range item.Embedding {
			if math.IsNaN(float64(number)) || math.IsInf(float64(number), 0) {
				return nil, fmt.Errorf("embedding API returned invalid vector")
			}
		}
		result[item.Index] = item.Embedding
	}
	for _, vector := range result {
		if len(vector) != e.dims {
			return nil, fmt.Errorf("embedding API returned an incomplete batch")
		}
	}
	return result, nil
}

func Encode(vector []float32) []byte {
	data := make([]byte, len(vector)*4)
	for i, value := range vector {
		binary.LittleEndian.PutUint32(data[i*4:], math.Float32bits(value))
	}
	return data
}

func Decode(data []byte, dims int) ([]float32, error) {
	if dims < 1 || len(data) != dims*4 {
		return nil, fmt.Errorf("invalid vector blob length")
	}
	vector := make([]float32, dims)
	for i := range vector {
		vector[i] = math.Float32frombits(binary.LittleEndian.Uint32(data[i*4:]))
	}
	return vector, nil
}
