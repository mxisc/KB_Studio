package store

import (
	"errors"
	"sort"
	"sync"
	"time"

	"kbgo/internal/memory"
	"kbgo/internal/memory/model"
	"kbgo/internal/memory/policy"
	"kbgo/internal/memory/source"
)

// A bounded rolling sample and fixed labels; user content never forms a label.
type memoryMetrics struct {
	mu      sync.Mutex
	samples map[string][]int64
	counts  map[string]int64
}

func metricFailure(err error) string {
	switch {
	case err == nil:
		return "success"
	case errors.Is(err, policy.ErrForbidden), errors.Is(err, source.ErrForbidden):
		return "denied"
	case errors.Is(err, policy.ErrStale):
		return "expired"
	case errors.Is(err, source.ErrStale), errors.Is(err, memory.ErrConflict):
		return "conflict"
	case errors.Is(err, model.ErrBudget):
		return "budget-overflow"
	default:
		return "failed"
	}
}

func (m *memoryMetrics) observe(operation string, started time.Time, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.samples == nil {
		m.samples, m.counts = map[string][]int64{}, map[string]int64{}
	}
	sample := m.samples[operation]
	if len(sample) == 512 {
		copy(sample, sample[1:])
		sample = sample[:511]
	}
	m.samples[operation] = append(sample, time.Since(started).Microseconds())
	m.counts[operation+"."+metricFailure(err)]++
}

func (m *memoryMetrics) count(label string, n int64) {
	switch label {
	case "write.readback-failed", "write.index-recovery-pending", "write.duplicate", "recovery.operations", "recovery.superseded":
	default:
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.samples == nil {
		m.samples, m.counts = map[string][]int64{}, map[string]int64{}
	}
	m.counts[label] += n
}

func (m *memoryMetrics) snapshot() map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	latency := map[string]any{}
	for operation, values := range m.samples {
		sorted := append([]int64{}, values...)
		sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
		if len(sorted) > 0 {
			latency[operation] = map[string]any{"samples": len(sorted),
				"p50_ms": float64(sorted[(len(sorted)-1)*50/100]) / 1000,
				"p95_ms": float64(sorted[(len(sorted)-1)*95/100]) / 1000}
		}
	}
	counts := map[string]int64{}
	for label, value := range m.counts {
		counts[label] = value
	}
	return map[string]any{"window": "last-512-per-operation", "latency": latency, "counts": counts,
		"lifetime": "current-store-process"}
}
