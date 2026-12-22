package store

import (
	"encoding/json"
	"errors"
	"sort"

	"kbgo/internal/memory"
	"kbgo/internal/memory/source"
)

type sourceDependency struct {
	memory.SourceRef
	ScopeID memory.ID `json:"scope_id"`
}

func dependencyJSON(d sourceDependency) string {
	raw, _ := json.Marshal(d)
	raw, _ = memory.CanonicalJSON(raw)
	return string(raw)
}

// mergeSourceDependencies retains distinct locators and requires one version,
// path and scope per physical source. Hash equality never replaces identity.
func mergeSourceDependencies(groups ...[]sourceDependency) ([]sourceDependency, error) {
	versions := map[string]sourceDependency{}
	seen := map[string]bool{}
	result := []sourceDependency{}
	total := int64(0)
	for _, group := range groups {
		for _, d := range group {
			id, err := memory.SourceID(d.ProviderID, d.RecordID)
			if err != nil || d.ScopeID.Validate() != nil || d.Version == "" ||
				len(d.ContentSHA256) != 64 || d.Locator.Validate() != nil {
				return nil, errors.New("invalid source dependency")
			}
			if previous, ok := versions[id]; ok {
				if previous.VersionRef != d.VersionRef || previous.Path != d.Path || previous.ScopeID != d.ScopeID {
					return nil, errors.New("incompatible source versions")
				}
			} else {
				versions[id] = d
				if len(versions) > 64 {
					return nil, source.ErrLimit
				}
			}
			if d.Locator.Kind == "byte" && *d.Locator.Start == 0 {
				key := id + ":full"
				if !seen[key] {
					total += *d.Locator.End
					seen[key] = true
					if total > 8<<20 {
						return nil, source.ErrLimit
					}
				}
			}
			key := dependencyJSON(d)
			if !seen[key] {
				seen[key] = true
				result = append(result, d)
			}
		}
	}
	sort.Slice(result, func(i, j int) bool { return dependencyJSON(result[i]) < dependencyJSON(result[j]) })
	return result, nil
}
