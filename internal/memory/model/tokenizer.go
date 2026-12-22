// Package model supplies exact, pinned token counting. It does not infer an
// encoding from a model alias or send knowledge to an unregistered endpoint.
package model

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/tiktoken-go/tokenizer"

	"kbgo/internal/memory"
)

var (
	ErrUnavailable = errors.New("TOKENIZER_UNAVAILABLE")
	ErrMismatch    = errors.New("MODEL_PROFILE_MISMATCH")
)

const (
	Implementation  = "github.com/tiktoken-go/tokenizer"
	Version         = "v0.6.2"
	Encoding        = "cl100k_base"
	ResourcesSHA256 = "223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7"
	MaxPayloadBytes = 128 << 10
)

// The report is part of the implementation identity, not a user-supplied
// verification badge. See docs/tokenizer.md for the reference and scope.
const compatibilityReport = "kb-studio/cl100k-v1;tokenizer-v0.6.2;official-vocabulary-223921b76ee99bde995b7ff738513eef100fb51d18c93597a113bcffe865b2a7;literal,reject,allow-listed;no-bos-eos;service-block-v1"

func ValidationReference() memory.VersionRef {
	return memory.VersionRef{
		RecordLink: memory.RecordLink{ProviderID: "external:tokenizer-compliance", RecordID: "cl100k-v1"},
		Version:    "v1", ContentSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(compatibilityReport))),
	}
}

type Tokenizer interface {
	Count(context.Context, string) (int, error)
	Fingerprint() string
}

type counter struct {
	codec       tokenizer.Codec
	fingerprint string
	policy      string
	allowed     map[string]bool
}

var local struct {
	sync.Once
	codec tokenizer.Codec
	err   error
}

// Four bounded counting operations may finish after their caller's deadline;
// no request lease, transaction or Vault lock is held by these operations.
var countingSlots = make(chan struct{}, 4)

var specials = []string{"<|endoftext|>", "<|endofprompt|>", "<|fim_prefix|>", "<|fim_middle|>", "<|fim_suffix|>"}

func loadLocal() {
	local.codec, local.err = tokenizer.Get(tokenizer.Cl100kBase)
	if local.err != nil {
		return
	}
	// Reconstruct the official rank-ordered resource from the embedded codec.
	// This verifies every byte of every token, including non-UTF-8 byte tokens,
	// rather than trusting a constant next to the implementation.
	hash := sha256.New()
	for rank := uint(0); rank < 100256; rank++ {
		piece, err := local.codec.Decode([]uint{rank})
		if err != nil {
			local.err = ErrUnavailable
			return
		}
		fmt.Fprintf(hash, "%s %d\n", base64.StdEncoding.EncodeToString([]byte(piece)), rank)
	}
	if fmt.Sprintf("%x", hash.Sum(nil)) != ResourcesSHA256 {
		local.err = ErrUnavailable
	}
}

// Open accepts only explicitly verified model snapshots. HTTP profiles remain
// unavailable until a registered implementation can meet the same contract.
func Open(p memory.ModelProfile) (Tokenizer, error) {
	if p.Validate() != nil || p.State != memory.Active {
		return nil, ErrMismatch
	}
	t := p.Tokenizer
	if t.Kind != "pure-go" {
		return nil, ErrUnavailable
	}
	window := int64(0)
	switch p.ModelID {
	case "gpt-4-0314", "gpt-4-0613":
		window = 8192
	case "gpt-3.5-turbo-0125":
		window = 16385
	case "gpt-4-turbo-2024-04-09":
		window = 128000
	}
	if window == 0 || p.ModelRevision != p.ModelID || p.ContextWindow != window ||
		t.Implementation != Implementation || t.Version != Version || t.Encoding != Encoding ||
		t.ResourcesSHA256 != ResourcesSHA256 || t.AddBOS || t.AddEOS {
		return nil, ErrMismatch
	}
	ref := ValidationReference()
	if p.ValidationRef == nil || *p.ValidationRef != ref {
		return nil, ErrMismatch
	}
	if p.Rendering.TemplateVersion != TemplateVersion || p.Rendering.TemplateSHA256 != TemplateSHA256() ||
		p.Rendering.CountScope != "service-block" {
		return nil, ErrMismatch
	}
	allowed := map[string]bool{}
	for _, token := range t.AllowedSpecials {
		if !containsSpecial(token) {
			return nil, ErrMismatch
		}
		allowed[token] = true
	}
	local.Do(loadLocal)
	if local.err != nil {
		return nil, ErrUnavailable
	}
	fingerprint, err := p.Fingerprint()
	if err != nil {
		return nil, ErrMismatch
	}
	return &counter{codec: local.codec, fingerprint: fingerprint, policy: t.SpecialPolicy, allowed: allowed}, nil
}

func containsSpecial(token string) bool {
	for _, known := range specials {
		if token == known {
			return true
		}
	}
	return false
}

func (c *counter) Fingerprint() string { return c.fingerprint }

func (c *counter) Count(ctx context.Context, text string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if len(text) > MaxPayloadBytes || !utf8.ValidString(text) || !boundedRuns(text) {
		return 0, ErrUnavailable
	}
	// Special markers not in the allow list are rejected before tokenization;
	// ordinary/literal policy keeps their bytes as ordinary text.
	if c.policy != "literal" {
		for _, token := range specials {
			if strings.Contains(text, token) && !c.allowed[token] {
				return 0, ErrMismatch
			}
		}
	}
	select {
	case countingSlots <- struct{}{}:
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	type result struct {
		count int
		err   error
	}
	done := make(chan result, 1)
	go func() {
		defer func() { <-countingSlots }()
		count, err := c.count(text)
		done <- result{count, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			return 0, ErrUnavailable
		}
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		return r.count, nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (c *counter) count(text string) (int, error) {
	if c.policy != "allow-listed" {
		return c.codec.Count(text)
	}
	keys := make([]string, 0, len(c.allowed))
	for token := range c.allowed {
		keys = append(keys, token)
	}
	sort.Strings(keys)
	total := 0
	for {
		start, marker := len(text), ""
		for _, token := range keys {
			if index := strings.Index(text, token); index >= 0 && index < start {
				start, marker = index, token
			}
		}
		n, err := c.codec.Count(text[:start])
		if err != nil {
			return 0, err
		}
		total += n
		if marker == "" {
			return total, nil
		}
		total++
		text = text[start+len(marker):]
	}
}

// The upstream BPE uses quadratic pair scanning. Bound its individual pieces
// before dispatch; exceeding an availability guard never returns an estimate.
// Each regex piece contains at most two consecutive character classes.
func boundedRuns(text string) bool {
	previous, run := -1, 0
	for _, r := range text {
		class := 3
		if unicode.IsLetter(r) {
			class = 0
		} else if unicode.IsNumber(r) {
			class = 1
		} else if unicode.IsSpace(r) {
			class = 2
		}
		if class == previous {
			run += utf8.RuneLen(r)
		} else {
			previous, run = class, utf8.RuneLen(r)
		}
		if run > 1024 {
			return false
		}
	}
	return true
}
