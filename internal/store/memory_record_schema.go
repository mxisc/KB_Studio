package store

// Additive version four tracks every controlled path, including identity
// conflicts and old aliases, independently of the single current source row.
func memoryRecordSchemaTables() []memoryTable {
	return []memoryTable{{
		name: "memory_source_paths", primary: []string{"provider_id", "path_key", "source_id"},
		columns: []memoryColumn{
			memoryID("provider_id"), memoryHash("path_key"), memoryBytes("path", 1024),
			memoryID("source_id"), memoryID("scope_id"),
			memoryEnum("state", "current", "moved", "deleted", "quarantined", "identity-conflict"),
		},
		indexes: []memoryIndex{memoryKey("memory_paths_source", "source_id", "state")},
	}}
}
