package store

// Version two is additive: version-one definitions and their digests remain
// immutable, so interrupted MySQL initialization can still be verified/resumed.
func memoryAuthSchemaTables() []memoryTable {
	return []memoryTable{
		{
			name: "memory_role_policy", primary: []string{"role_id"},
			columns: []memoryColumn{memoryBytes("role_id", 256), memoryJSON("providers_json")},
		},
		{
			name: "memory_client_policy", primary: []string{"client_id"},
			columns: []memoryColumn{memoryBytes("client_id", 256), memoryJSON("bindings_json")},
		},
		{
			name: "memory_provider_policy", primary: []string{"provider_id"},
			columns: []memoryColumn{memoryID("provider_id"), memoryBool("enabled"), memoryJSON("limits_json")},
		},
	}
}
