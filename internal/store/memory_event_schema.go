package store

// Version three records source-event transaction identities. Prior schema
// definitions remain immutable.
func memoryEventSchemaTables() []memoryTable {
	return []memoryTable{{
		name: "memory_source_events", primary: []string{"event_id"},
		columns: []memoryColumn{
			memoryID("event_id"), memoryID("operation_id"), memoryHash("input_digest"),
			memoryID("vault_id"), memoryPositive("recovery_epoch"), memoryNumber("corpus_revision"),
			memoryNumber("observed_at"), memoryJSON("source_ids_json"), memoryEnum("outcome", "done", "superseded", "cancelled"),
		},
		indexes: []memoryIndex{memoryKey("memory_events_operation", "operation_id")},
	}}
}
