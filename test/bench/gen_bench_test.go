package bench_test

import (
	"testing"

	"github.com/nectar-honeypot/nectar/internal/core"
)

const benchTargetBytes = 50 * 1024

func newBenchEngine(b *testing.B) *core.Engine {
	b.Helper()
	seeder := core.NewSeeder([]byte("bench-secret-current-32-bytes-00"), nil)
	eng, err := core.NewEngine(seeder)
	if err != nil {
		b.Fatalf("core.NewEngine: %v", err)
	}
	return eng
}

func BenchmarkGenerate50KBHTML(b *testing.B) {
	eng := newBenchEngine(b)
	req := core.GenRequest{
		Kind:        core.KindHTML,
		Protocol:    "http",
		Resource:    "/internal-docs/auth/rev-4.2/matrix",
		TargetBytes: benchTargetBytes,
	}

	// Warm check and byte-count reporting.
	sample := eng.Generate(req)
	if len(sample.Body) == 0 {
		b.Fatal("generated empty HTML body")
	}
	b.SetBytes(int64(len(sample.Body)))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		doc := eng.Generate(req)
		if len(doc.Body) == 0 {
			b.Fatal("empty body")
		}
	}
}

func BenchmarkGenerate50KBJSON(b *testing.B) {
	eng := newBenchEngine(b)
	req := core.GenRequest{
		Kind:        core.KindJSON,
		Protocol:    "mcp",
		Resource:    "/tools/fetch_internal_runbook",
		TargetBytes: benchTargetBytes,
	}

	sample := eng.Generate(req)
	if len(sample.Body) == 0 {
		b.Fatal("generated empty JSON body")
	}
	b.SetBytes(int64(len(sample.Body)))
	b.ReportAllocs()
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		doc := eng.Generate(req)
		if len(doc.Body) == 0 {
			b.Fatal("empty body")
		}
	}
}
