package main

// A fourth index, only on an installation with BAIT_SEED: the settings somebody keeps
// next to the data, with the visitor's own password in them (thread.go).

import (
	"maps"
	"slices"
	"strconv"
)

const (
	esConfig        = "billing-config"
	esConfigMapping = `{"properties":{"service":{"type":"keyword"},"env":{"type":"keyword"},"db_host":{"type":"keyword"},"db_name":{"type":"keyword"},"db_user":{"type":"keyword"},"db_password":{"type":"keyword","index":false},"smtp_host":{"type":"keyword"},"smtp_port":{"type":"integer"},"smtp_user":{"type":"keyword"},"smtp_password":{"type":"keyword","index":false},"schedule":{"type":"keyword"},"bucket":{"type":"keyword"},"updated_at":{"type":"date"}}}`
)

var esConfigDocs = []map[string]any{
	{"service": "billing-api", "env": "production", "db_host": "10.0.3.12", "db_name": "billing", "db_user": "billing", "db_password": plantFixed, "updated_at": "2026-03-02T09:14:51Z"},
	{"service": "invoice-mailer", "env": "production", "smtp_host": MachineFQDN, "smtp_port": 25, "smtp_user": "billing", "smtp_password": plantFixed, "updated_at": "2026-03-02T09:16:20Z"},
	{"service": "backup-export", "env": "production", "schedule": "30 2 * * *", "bucket": "office-backups", "updated_at": "2026-05-18T16:40:07Z"},
}

// esConfigIndex adds the index, or takes it away. Before the decoy starts.
func esConfigIndex(on bool) {
	esIndices = slices.DeleteFunc(slices.Clone(esIndices), func(ix string) bool { return ix == esConfig })
	delete(esDocs, esConfig)
	delete(esPriStore, esConfig)
	if on {
		esIndices = append([]string{esConfig}, esIndices...) // by name, as the shards answer
		esDocs[esConfig], esPriStore[esConfig] = len(esConfigDocs), "9.8kb"
	}
}

// esSourceFor is document n of ix as ip reads it.
func esSourceFor(ip, ix string, n int) map[string]any {
	if ix != esConfig {
		return esSource(ix, n)
	}
	doc := maps.Clone(esConfigDocs[n])
	for k, v := range doc {
		if s, ok := v.(string); ok {
			doc[k] = planted(ip, "es", esConfig, s)
		}
	}
	return doc
}

// esCatIndices is _cat/indices: the three data indices, and the fourth one where it is.
func esCatIndices() esList {
	l := esList{head: []string{"health", "status", "index", "uuid", "pri", "rep", "docs.count", "docs.deleted", "store.size", "pri.store.size"},
		right: func(i int) bool { return i >= 4 }}
	for _, row := range [][]string{
		{"yellow", "open", esConfig, "Tq5w", "1", "1", strconv.Itoa(len(esConfigDocs)), "0", "19.6kb", "9.8kb"},
		{"yellow", "open", "customers", "9Xk2", "1", "1", "48211", "0", "31.2mb", "15.6mb"},
		{"yellow", "open", "invoices", "aQ7d", "1", "1", "210430", "0", "190.4mb", "95.2mb"},
		{"yellow", "open", "payments", "Lm3s", "1", "1", "91233", "0", "60.1mb", "30.0mb"},
	} {
		if slices.Contains(esIndices, row[2]) {
			l.rows = append(l.rows, row)
		}
	}
	return l
}
