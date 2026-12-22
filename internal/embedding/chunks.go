package embedding

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CacheVersion separates whole-document embeddings from chunk aggregation.
const CacheVersion = "utf8-chunks-mean-v1"

type inputChunk struct {
	owner int
	text  string
}

func chunkBytes(model string) int {
	// Conservative UTF-8 byte budgets, not claimed tokenizer measurements.
	// These leave room for model-specific tokenization and special tokens.
	switch strings.TrimPrefix(model, "Pro/") {
	case "BAAI/bge-large-zh-v1.5", "BAAI/bge-large-en-v1.5", "netease-youdao/bce-embedding-base_v1":
		return 256
	case "Qwen/Qwen3-Embedding-8B", "Qwen/Qwen3-Embedding-4B", "Qwen/Qwen3-Embedding-0.6B":
		return 16384
	default:
		return 4096
	}
}

func splitInputs(input []string, limit int) ([]inputChunk, error) {
	chunks := []inputChunk{}
	for owner, text := range input {
		if !utf8.ValidString(text) || strings.TrimSpace(text) == "" {
			return nil, fmt.Errorf("embedding input must be nonempty UTF-8 text")
		}
		for len(text) > limit {
			end := limit
			for !utf8.RuneStart(text[end]) {
				end--
			}
			// Prefer a nearby paragraph/word boundary without trimming or
			// overlapping content; concatenating the chunks restores input.
			for pos := end; pos > limit*3/4; {
				r, size := utf8.DecodeLastRuneInString(text[:pos])
				if unicode.IsSpace(r) || strings.ContainsRune("。！？.!?", r) {
					end = pos
					break
				}
				pos -= size
			}
			chunks = append(chunks, inputChunk{owner: owner, text: text[:end]})
			text = text[end:]
		}
		if len(text) > 0 {
			chunks = append(chunks, inputChunk{owner: owner, text: text})
		}
	}
	return chunks, nil
}
