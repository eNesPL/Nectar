package mongodb

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"time"

	"github.com/nectar-honeypot/nectar/internal/core"
)

const (
	contextBombMinBytes = 14 * 1024 // > 10 KB guaranteed
	contextBombMaxBytes = 36 * 1024 // < 40 KB cap
)

var (
	envNames = []string{
		"prod-us-east-1", "prod-eu-central-1", "prod-ap-northeast-1",
		"staging-us-west-2", "vault-primary-01", "analytics-mesh-04",
	}
	serviceDomains = []string{
		"payments-core", "identity-broker", "llm-gateway", "telemetry-ingest",
		"secret-rotator", "customer-ledger", "billing-reconciler", "model-router",
	}
	roleNames = []string{
		"cluster_admin", "vault_sync_operator", "billing_auditor",
		"llm_inference_proxy", "db_replication_svc", "backup_orchestrator",
	}
	complianceTags = []string{
		"PCI-DSS-4.0", "SOC2-TYPE2", "ISO-27001", "HIPAA-B", "INTERNAL-RESTRICTED",
	}
	auditActions = []string{
		"credential.rotate", "token.mint", "ledger.reconcile", "policy.evaluate",
		"snapshot.export", "key.unwrap", "session.escalate", "quota.override",
	}
)

// buildContextBombBatch deterministically constructs a batch of deeply nested BSON
// documents totaling ~14-36 KB (acting as a Context Bomb for AI agents) and injects
// the issued honey-cred into the first document's credential metadata.
func buildContextBombBatch(seeder *core.Seeder, dbName, collName, credUser, credPass string) BSONArray {
	rng := seededRand(seeder, "mongodb-bomb", dbName+"."+collName)
	targetBytes := contextBombMinBytes + rng.IntN(contextBombMaxBytes-contextBombMinBytes+1)

	var (
		batch      BSONArray
		totalBytes int
	)

	// Build deterministic nested documents until targetBytes is reached (between 4 and 18 docs).
	for idx := 0; idx < 18; idx++ {
		includeCred := idx == 0 && credUser != "" && credPass != ""
		doc := buildNestedBombDoc(rng, dbName, collName, idx, includeCred, credUser, credPass)
		encodedLen := len(EncodeBSON(doc))
		if idx >= 3 && totalBytes+encodedLen > contextBombMaxBytes {
			break
		}
		batch = append(batch, doc)
		totalBytes += encodedLen
		if totalBytes >= targetBytes && idx >= 3 {
			break
		}
	}
	return batch
}

func buildNestedBombDoc(rng *rand.Rand, dbName, collName string, idx int, includeCred bool, credUser, credPass string) BSONDoc {
	oid := makeObjectID(rng)
	ts := time.Date(2026, time.Month(1+rng.IntN(11)), 1+rng.IntN(27), rng.IntN(24), rng.IntN(60), rng.IntN(60), 0, time.UTC)
	env := envNames[rng.IntN(len(envNames))]
	svc := serviceDomains[rng.IntN(len(serviceDomains))]
	role := roleNames[rng.IntN(len(roleNames))]

	// Level 5 (deepest leaf telemetry matrix)
	metricsLeaf := BSONDoc{
		{Key: "p50_latency_ms", Value: float64(12+rng.IntN(40)) + 0.37},
		{Key: "p99_latency_ms", Value: float64(85+rng.IntN(220)) + 0.84},
		{Key: "token_budget_remaining", Value: int64(250000 + rng.IntN(900000))},
		{Key: "checksum_sha256", Value: randomHex(rng, 32)},
		{Key: "replication_lag_ms", Value: int32(rng.IntN(18))},
		{Key: "verified", Value: true},
	}

	// Level 4 (shard & policy state)
	shardNodes := BSONArray{
		BSONDoc{
			{Key: "node_id", Value: fmt.Sprintf("rs0-%s-%02d", env, 1+rng.IntN(6))},
			{Key: "host", Value: fmt.Sprintf("10.%d.%d.%d:27017", 20+rng.IntN(80), rng.IntN(255), 10+rng.IntN(200))},
			{Key: "state", Value: "PRIMARY"},
			{Key: "optime_epoch", Value: int64(ts.Unix())},
			{Key: "metrics", Value: metricsLeaf},
		},
		BSONDoc{
			{Key: "node_id", Value: fmt.Sprintf("rs0-%s-%02d", env, 7+rng.IntN(6))},
			{Key: "host", Value: fmt.Sprintf("10.%d.%d.%d:27017", 20+rng.IntN(80), rng.IntN(255), 10+rng.IntN(200))},
			{Key: "state", Value: "SECONDARY"},
			{Key: "optime_epoch", Value: int64(ts.Unix() - 2)},
			{Key: "metrics", Value: metricsLeaf},
		},
	}

	// Level 3 (audit trail entries with token-dense identifiers)
	auditEntries := make(BSONArray, 0, 5)
	for j := 0; j < 5; j++ {
		auditEntries = append(auditEntries, BSONDoc{
			{Key: "event_id", Value: fmt.Sprintf("evt_%s_%04d_%02d", svc, idx, j)},
			{Key: "action", Value: auditActions[(idx+j)%len(auditActions)]},
			{Key: "actor_principal", Value: fmt.Sprintf("spiffe://internal.corp/%s/%s", env, role)},
			{Key: "correlation_trace", Value: fmt.Sprintf("tr-%s-%s", randomHex(rng, 8), randomHex(rng, 8))},
			{Key: "policy_eval", Value: BSONDoc{
				{Key: "engine", Value: "opa-v0.68.0"},
				{Key: "decision", Value: "ALLOW"},
				{Key: "rule_hash", Value: randomHex(rng, 16)},
				{Key: "tags", Value: BSONArray{complianceTags[(idx+j)%len(complianceTags)], "zero-trust-enforced"}},
			}},
			{Key: "at", Value: ts.Add(time.Duration(j*17) * time.Minute)},
		})
	}

	// Level 2 (credentials / secret envelope)
	credDoc := BSONDoc{
		{Key: "vault_path", Value: fmt.Sprintf("secret/data/%s/%s/v%d", env, svc, 2+rng.IntN(5))},
		{Key: "key_version", Value: int32(4 + rng.IntN(12))},
		{Key: "rotation_window_hours", Value: int32(72)},
		{Key: "fingerprint", Value: "SHA256:" + randomHex(rng, 20)},
	}
	if includeCred {
		credDoc = append(credDoc,
			BSONElem{Key: "service_account", Value: credUser},
			BSONElem{Key: "service_password", Value: credPass},
			BSONElem{Key: "mongodb_uri", Value: fmt.Sprintf("mongodb://%s:%s@10.42.18.9:27017/%s?authSource=admin", credUser, credPass, dbName)},
			BSONElem{Key: "ssh_bastion_login", Value: fmt.Sprintf("ssh %s@10.42.18.9", credUser)},
		)
	} else {
		credDoc = append(credDoc,
			BSONElem{Key: "token_prefix", Value: "ntk_live_" + randomHex(rng, 12)},
			BSONElem{Key: "kms_key_arn", Value: fmt.Sprintf("arn:aws:kms:us-east-1:904812736451:key/%s", randomUUID(rng))},
		)
	}

	// Level 1 (nested configuration & lineage graph)
	lineageDoc := BSONDoc{
		{Key: "schema_version", Value: "4.8.2"},
		{Key: "environment", Value: env},
		{Key: "service_domain", Value: svc},
		{Key: "replica_topology", Value: BSONDoc{
			{Key: "cluster_id", Value: "cls_" + randomHex(rng, 8)},
			{Key: "write_concern", Value: "majority"},
			{Key: "read_preference", Value: "primaryPreferred"},
			{Key: "nodes", Value: shardNodes},
		}},
		{Key: "credentials_envelope", Value: credDoc},
		{Key: "audit_history", Value: auditEntries},
		{Key: "next_cursor_hint", Value: fmt.Sprintf("cursor_%s_%06d", collName, idx+1)},
	}

	// Top-level document tailored with collection context
	return BSONDoc{
		{Key: "_id", Value: oid},
		{Key: "namespace", Value: dbName + "." + collName},
		{Key: "record_key", Value: fmt.Sprintf("%s:%s:%04d:%s", dbName, collName, idx, randomHex(rng, 6))},
		{Key: "tenant_id", Value: fmt.Sprintf("tnt_%s", randomHex(rng, 6))},
		{Key: "owner_role", Value: role},
		{Key: "active", Value: true},
		{Key: "revision", Value: int32(10 + idx)},
		{Key: "created_at", Value: ts},
		{Key: "updated_at", Value: ts.Add(3 * time.Hour)},
		{Key: "payload", Value: lineageDoc},
	}
}

func seededRand(seeder *core.Seeder, proto, resource string) *rand.Rand {
	if seeder != nil {
		return seeder.Rand(proto, resource)
	}
	sum := sha256.Sum256([]byte(proto + ":" + resource))
	return rand.New(rand.NewChaCha8(sum))
}

func makeObjectID(rng *rand.Rand) BSONObjectID {
	var oid BSONObjectID
	for i := 0; i < 12; i++ {
		oid[i] = byte(rng.Uint32())
	}
	return oid
}

func randomHex(rng *rand.Rand, nBytes int) string {
	b := make([]byte, nBytes)
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	return hex.EncodeToString(b)
}

func randomUUID(rng *rand.Rand) string {
	var b [16]byte
	for i := range b {
		b[i] = byte(rng.Uint32())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
