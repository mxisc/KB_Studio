package store

import (
	"fmt"
	"strings"
)

// Memory schema definitions are shared; only the
// physical representation and schema inspection belong to the dialects.
// References are checked by future Store use cases in their own short
// transactions, never by cascading deletion of authoritative records.
type memoryColumn struct {
	name     string
	kind     string
	maxBytes int
	nullable bool
	values   []string
}

type memoryIndex struct {
	name    string
	columns []string
	unique  bool
}

type memoryTable struct {
	name    string
	columns []memoryColumn
	primary []string
	indexes []memoryIndex
	checks  []string
}

func memoryID(name string) memoryColumn {
	return memoryColumn{name: name, kind: "ascii", maxBytes: 96}
}

func memoryBytes(name string, max int) memoryColumn {
	return memoryColumn{name: name, kind: "bytes", maxBytes: max}
}

func memoryText(name string) memoryColumn { return memoryColumn{name: name, kind: "text"} }
func memoryJSON(name string) memoryColumn {
	return memoryColumn{name: name, kind: "json", maxBytes: 1 << 20}
}
func memoryHash(name string) memoryColumn {
	return memoryColumn{name: name, kind: "hash", maxBytes: 64}
}
func memoryNumber(name string) memoryColumn {
	return memoryColumn{name: name, kind: "number"}
}
func memoryPositive(name string) memoryColumn {
	return memoryColumn{name: name, kind: "positive"}
}
func memoryBool(name string) memoryColumn { return memoryColumn{name: name, kind: "bool"} }
func memoryEnum(name string, values ...string) memoryColumn {
	return memoryColumn{name: name, kind: "ascii", maxBytes: 32, values: values}
}
func (c memoryColumn) optional() memoryColumn { c.nullable = true; return c }

func memoryKey(name string, columns ...string) memoryIndex {
	return memoryIndex{name: name, columns: columns}
}
func memoryUnique(name string, columns ...string) memoryIndex {
	return memoryIndex{name: name, columns: columns, unique: true}
}

func memorySchemaTables() []memoryTable {
	knowledge := func() memoryColumn {
		return memoryEnum("kind", "fact", "decision", "experience", "procedure", "reference")
	}
	verified := func() memoryColumn {
		return memoryEnum("status", "verified", "needs-verification")
	}
	registration := func() memoryColumn { return memoryJSON("registration_json") }
	state := func() memoryColumn { return memoryEnum("state", "draft", "active", "disabled") }
	validity := "valid_until IS NULL OR valid_from IS NULL OR valid_until > valid_from"
	return []memoryTable{
		{
			name: "memory_scopes", primary: []string{"scope_id"},
			columns: []memoryColumn{
				memoryID("scope_id"), memoryID("scope_key"), memoryBytes("name", 256),
				memoryID("parent_id").optional(), memoryEnum("kind", "global", "project", "device", "service"),
				memoryJSON("authority_ref").optional(), registration(),
			},
			indexes: []memoryIndex{
				memoryUnique("memory_scopes_key", "scope_key"), memoryKey("memory_scopes_parent", "parent_id"),
			},
			checks: []string{"parent_id IS NULL OR parent_id <> scope_id"},
		},
		{
			name: "memory_providers", primary: []string{"provider_id"},
			columns: []memoryColumn{
				memoryID("provider_id"), memoryEnum("kind", "local", "central", "external"),
				memoryID("vault_id").optional(), memoryBytes("external_project", 256).optional(),
				memoryJSON("credential_ref").optional(), registration(),
			},
		},
		{
			name: "memory_scope_bindings", primary: []string{"provider_id", "external_scope"},
			columns: []memoryColumn{
				memoryID("provider_id"), memoryBytes("external_scope", 256), memoryID("scope_id"), registration(),
			},
			indexes: []memoryIndex{memoryKey("memory_bindings_scope", "scope_id")},
		},
		{
			name: "memory_topics", primary: []string{"topic_id"},
			columns: []memoryColumn{
				memoryID("topic_id"), memoryID("scope_id"), memoryBytes("title", 256), memoryJSON("tags_json"), registration(),
			},
			indexes: []memoryIndex{memoryKey("memory_topics_scope", "scope_id", "topic_id")},
		},
		{
			name: "memory_sources", primary: []string{"source_id"},
			columns: []memoryColumn{
				memoryID("source_id"), memoryID("provider_id"), memoryBytes("record_id", 1024), memoryID("scope_id"),
				knowledge(), memoryBytes("path", 1024).optional(), memoryHash("path_key").optional(),
				memoryBytes("version", 256), memoryHash("content_sha256"), verified(),
				memoryEnum("fresh_state", "fresh", "stale", "unknown", "missing", "forbidden", "deleted"),
				memoryEnum("lifecycle", "current", "moved", "deleted", "quarantined", "identity-conflict"),
				memoryNumber("valid_from").optional(), memoryNumber("valid_until").optional(),
				memoryNumber("verified_at").optional(), memoryNumber("observed_at"), memoryJSON("metadata_json"),
			},
			indexes: []memoryIndex{
				memoryUnique("memory_sources_record", "provider_id", "record_id"),
				memoryKey("memory_sources_path", "provider_id", "path_key"),
				memoryKey("memory_sources_scope", "scope_id", "status", "fresh_state", "lifecycle"),
			},
			checks: []string{validity, "(path IS NULL AND path_key IS NULL) OR (path IS NOT NULL AND path_key IS NOT NULL)"},
		},
		{
			name: "memory_source_topics", primary: []string{"source_id", "topic_id"},
			columns: []memoryColumn{memoryID("source_id"), memoryID("topic_id")},
			indexes: []memoryIndex{memoryKey("memory_source_topics_topic", "topic_id", "source_id")},
		},
		{
			name: "memory_revisions", primary: []string{"source_id", "version", "content_sha256"},
			columns: []memoryColumn{
				memoryID("source_id"), memoryBytes("version", 256), memoryHash("content_sha256"),
				memoryBytes("archive_path", 1024).optional(), memoryNumber("observed_at"),
			},
			indexes: []memoryIndex{memoryKey("memory_revisions_observed", "source_id", "observed_at")},
		},
		{
			name: "memory_claims", primary: []string{"unit_id"},
			columns: []memoryColumn{
				memoryID("unit_id"), memoryID("source_id"), memoryBytes("claim_key", 64), knowledge(),
				memoryBytes("subject", 1024), memoryBytes("predicate", 256),
				memoryJSON("value_json"), memoryJSON("qualifiers_json"), memoryJSON("structure_json"), verified(),
			},
			indexes: []memoryIndex{
				memoryUnique("memory_claims_source_key", "source_id", "claim_key"),
				memoryKey("memory_claims_subject", "subject", "predicate"),
			},
		},
		{
			name: "memory_agent_rules", primary: []string{"rule_id"},
			columns: []memoryColumn{
				memoryID("rule_id"), memoryID("source_id"), memoryBytes("source_version", 256),
				memoryEnum("kind", "constraint", "rule", "preference", "retrieval-policy"),
				memoryID("scope_id"), memoryBytes("authority", 256), memoryBool("required"),
				memoryNumber("valid_from").optional(), memoryNumber("valid_until").optional(), memoryJSON("approval_ref"),
			},
			indexes: []memoryIndex{
				memoryKey("memory_rules_scope", "scope_id", "kind"), memoryKey("memory_rules_source", "source_id"),
			},
			checks: []string{validity},
		},
		{
			name: "role_path_grants", primary: []string{"grant_id"},
			columns: []memoryColumn{
				memoryID("grant_id"), memoryBytes("role_id", 256), memoryBytes("path_prefix", 1024).optional(),
				memoryHash("path_prefix_key").optional(), memoryBytes("action", 96),
				memoryEnum("effect", "allow", "deny"),
			},
			indexes: []memoryIndex{memoryKey("memory_grants_role_path", "role_id", "action", "effect")},
			checks:  []string{"(path_prefix IS NULL AND path_prefix_key IS NULL) OR (path_prefix IS NOT NULL AND path_prefix_key IS NOT NULL)"},
		},
		{
			name: "memory_model_profiles", primary: []string{"profile_id"},
			columns: []memoryColumn{
				memoryID("profile_id"), memoryBytes("name", 256), memoryBytes("model_id", 256),
				memoryBytes("model_revision", 256), memoryPositive("context_window"), memoryJSON("tokenizer_json"),
				memoryJSON("rendering_json"), memoryHash("fingerprint"), state(),
				memoryJSON("validation_ref").optional(), registration(),
			},
			indexes: []memoryIndex{memoryKey("memory_profiles_fingerprint", "fingerprint", "state")},
			checks:  []string{"state <> 'active' OR validation_ref IS NOT NULL"},
		},
		{
			name: "memory_host_registrations", primary: []string{"host_id"},
			columns: []memoryColumn{
				memoryID("host_id"), memoryBytes("client_id", 256), memoryJSON("profile_bindings_json"),
				memoryJSON("capabilities_json"), memoryJSON("rule_placements_json"), state(), registration(),
			},
			indexes: []memoryIndex{memoryKey("memory_hosts_client", "client_id", "state")},
		},
		{
			name: "memory_endpoints", primary: []string{"endpoint_id"},
			columns: []memoryColumn{
				memoryID("endpoint_id"), memoryBytes("url", 2048),
				memoryJSON("credential_ref").optional(), state(), registration(),
			},
		},
		{
			name: "memory_egress_policies", primary: []string{"policy_id"},
			columns: []memoryColumn{
				memoryID("policy_id"), memoryID("scope_id"), memoryBool("include_descendants"),
				memoryEnum("mode", "deny", "allow"), memoryJSON("endpoint_refs_json"), memoryJSON("purposes_json"),
				memoryBool("local_tokenizer_required"), registration(),
			},
			indexes: []memoryIndex{memoryKey("memory_egress_scope", "scope_id", "mode")},
		},
	}
}

func memoryStateTable() memoryTable {
	return memoryTable{
		name: "memory_state", primary: []string{"key"},
		columns: []memoryColumn{memoryID("key"), memoryText("value")},
	}
}

// memorySQLFormat is used only by the dialect initialization code.
type memorySQLFormat struct{ mysql bool }

func (f memorySQLFormat) columnType(c memoryColumn) string {
	if !f.mysql {
		switch c.kind {
		case "number", "positive", "bool":
			return "INTEGER"
		case "blob":
			return "BLOB"
		default:
			return "TEXT COLLATE BINARY"
		}
	}
	switch c.kind {
	case "ascii", "hash":
		return fmt.Sprintf("VARCHAR(%d) CHARACTER SET ascii COLLATE ascii_bin", c.maxBytes)
	case "bytes":
		return fmt.Sprintf("VARBINARY(%d)", c.maxBytes)
	case "number", "positive", "bool":
		return "BIGINT"
	case "blob":
		return "LONGBLOB"
	default:
		return "LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin"
	}
}

func (f memorySQLFormat) checks(t memoryTable) []string {
	checks := make([]string, 0, len(t.columns)*2)
	for _, c := range t.columns {
		column := "`" + c.name + "`"
		length := "length(CAST(" + column + " AS BLOB))"
		if f.mysql {
			length = "length(" + column + ")"
		}
		switch c.kind {
		case "number", "positive", "bool":
			if !f.mysql {
				checks = append(checks, column+" IS NULL OR typeof("+column+") = 'integer'")
			}
			if c.kind == "bool" {
				checks = append(checks, column+" IN (0,1)")
			} else if c.kind == "positive" {
				checks = append(checks, column+" > 0")
			} else {
				checks = append(checks, column+" >= 0")
			}
		case "hash":
			checks = append(checks, length+" = 64")
		case "ascii", "bytes", "json":
			checks = append(checks, fmt.Sprintf("%s > 0 AND %s <= %d", length, length, c.maxBytes))
		}
		if len(c.values) > 0 {
			checks = append(checks, column+" IN ('"+strings.Join(c.values, "','")+"')")
		}
	}
	return append(checks, t.checks...)
}

func memoryCheckName(t memoryTable, i int) string { return fmt.Sprintf("%s_c%d", t.name, i+1) }

func (f memorySQLFormat) tableDDL(t memoryTable) string {
	parts := make([]string, 0, len(t.columns)+len(t.indexes))
	for _, c := range t.columns {
		def := "`" + c.name + "` " + f.columnType(c)
		if c.nullable {
			def += " NULL"
		} else {
			def += " NOT NULL"
		}
		parts = append(parts, def)
	}
	parts = append(parts, "PRIMARY KEY ("+memoryColumnList(t.primary)+")")
	for i, check := range f.checks(t) {
		parts = append(parts, "CONSTRAINT `"+memoryCheckName(t, i)+"` CHECK ("+check+")")
	}
	ddl := "CREATE TABLE `" + t.name + "` (\n" + strings.Join(parts, ",\n") + "\n)"
	if f.mysql {
		ddl += " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
	}
	return ddl
}

func memoryColumnList(columns []string) string {
	return "`" + strings.Join(columns, "`,`") + "`"
}

func memoryIndexDDL(t memoryTable, idx memoryIndex) string {
	unique := ""
	if idx.unique {
		unique = "UNIQUE "
	}
	return "CREATE " + unique + "INDEX `" + idx.name + "` ON `" + t.name + "` (" + memoryColumnList(idx.columns) + ")"
}
