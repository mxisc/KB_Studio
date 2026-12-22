package store

func memoryCurationSchemaTables() []memoryTable {
	return []memoryTable{
		{
			name: "memory_curations", primary: []string{"record_id"},
			columns: []memoryColumn{
				memoryID("record_id"), memoryID("source_id"), memoryID("target_source_id"),
				memoryEnum("kind", "verification", "wording", "recipe", "agent-rule"),
				memoryBytes("claim_key", 64).optional(), memoryBytes("source_version", 256),
				memoryHash("source_sha256"), memoryEnum("state", "active", "disabled", "stale"),
				memoryJSON("control_json"),
			},
			indexes: []memoryIndex{memoryKey("memory_curation_target", "target_source_id", "kind", "state")},
		},
		{
			name: "memory_curation_dependencies", primary: []string{"record_id", "source_id"},
			columns: []memoryColumn{
				memoryID("record_id"), memoryID("source_id"),
				memoryBytes("source_version", 256), memoryHash("source_sha256"),
			},
			indexes: []memoryIndex{memoryKey("memory_curation_dependency", "source_id", "record_id")},
		},
	}
}
