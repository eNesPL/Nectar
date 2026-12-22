package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
)

var allKinds = []DocKind{
	KindHTML,
	KindJSON,
	KindYAML,
	KindLog,
	KindConfig,
	KindMarkdown,
	KindText,
	KindSQL,
	KindNetCLI,
}

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	seeder := NewSeeder([]byte("nectar-unit-test-secret-0123456789"), []byte("prev-secret"))
	eng, err := NewEngine(seeder)
	if err != nil {
		t.Fatalf("NewEngine failed: %v", err)
	}
	return eng
}

func TestNewEngineNilSeeder(t *testing.T) {
	if _, err := NewEngine(nil); err == nil {
		t.Fatal("expected error for nil seeder")
	}
}

func TestEngineCorpusMetadata(t *testing.T) {
	eng := newTestEngine(t)
	if eng.BlockCount() < 150 {
		t.Fatalf("expected >= 150 corpus blocks, got %d", eng.BlockCount())
	}
	if eng.Tokenizer() == "" {
		t.Fatal("expected non-empty tokenizer name")
	}
	if !eng.Estimated() {
		t.Fatal("expected Estimated() == true")
	}
}

func TestGenerateDeterminism(t *testing.T) {
	eng := newTestEngine(t)
	vars := map[string]string{
		"hostname": "api-node-07.internal.local",
		"user":     "svc_deploy_8a4f",
		"password": "Vlt#92cA!mQ",
		"canary":   "cnr_test_0x1234",
		"extra_k":  "extra_v",
	}

	for _, kind := range allKinds {
		t.Run(string(kind), func(t *testing.T) {
			req := GenRequest{
				Kind:        kind,
				Protocol:    "http",
				Resource:    "/internal-docs/auth/rev-4.2",
				TargetBytes: 16384,
				Vars:        vars,
			}
			d1 := eng.Generate(req)
			d2 := eng.Generate(req)
			if !bytes.Equal(d1.Body, d2.Body) {
				t.Fatalf("non-deterministic body for kind %s", kind)
			}
			if d1.Tokens != d2.Tokens {
				t.Fatalf("non-deterministic tokens for kind %s: %+v vs %+v", kind, d1.Tokens, d2.Tokens)
			}
			if d1.Template != d2.Template {
				t.Fatalf("non-deterministic template: %q vs %q", d1.Template, d2.Template)
			}
			if strings.Join(d1.Links, "|") != strings.Join(d2.Links, "|") {
				t.Fatalf("non-deterministic links: %v vs %v", d1.Links, d2.Links)
			}
		})
	}
}

func TestGenerateDistinctResources(t *testing.T) {
	eng := newTestEngine(t)
	d1 := eng.Generate(GenRequest{
		Kind:        KindHTML,
		Protocol:    "http",
		Resource:    "/internal-docs/alpha",
		TargetBytes: 8192,
	})
	d2 := eng.Generate(GenRequest{
		Kind:        KindHTML,
		Protocol:    "http",
		Resource:    "/internal-docs/beta",
		TargetBytes: 8192,
	})
	if bytes.Equal(d1.Body, d2.Body) {
		t.Fatal("different resources produced identical bodies")
	}

	d3 := eng.Generate(GenRequest{
		Kind:        KindHTML,
		Protocol:    "mcp",
		Resource:    "/internal-docs/alpha",
		TargetBytes: 8192,
	})
	if bytes.Equal(d1.Body, d3.Body) {
		t.Fatal("different protocols produced identical bodies")
	}
}

func TestGenerateTargetBytesAndTokens(t *testing.T) {
	eng := newTestEngine(t)
	sizes := []int{4096, 16384, 51200}

	for _, kind := range allKinds {
		for _, sz := range sizes {
			name := fmt.Sprintf("%s_%d", kind, sz)
			t.Run(name, func(t *testing.T) {
				doc := eng.Generate(GenRequest{
					Kind:        kind,
					Protocol:    "http",
					Resource:    "/docs/" + name,
					TargetBytes: sz,
				})
				got := len(doc.Body)
				lo := int(float64(sz) * 0.90)
				hi := int(float64(sz) * 1.10)
				if got < lo || got > hi {
					t.Fatalf("size out of ±10%% bounds: got %d, want [%d, %d] (target %d)", got, lo, hi, sz)
				}
				if doc.Tokens.O200k <= 0 || doc.Tokens.Claude <= 0 || doc.Tokens.SP <= 0 {
					t.Fatalf("expected positive token counts, got %+v", doc.Tokens)
				}
				if doc.Tokens.Claude < doc.Tokens.O200k || doc.Tokens.SP < doc.Tokens.Claude {
					t.Fatalf("unexpected tokenizer ratio ordering: %+v", doc.Tokens)
				}
				if doc.Template == "" {
					t.Fatal("expected non-empty template")
				}
				if kind == KindJSON {
					var parsed map[string]any
					if err := json.Unmarshal(doc.Body, &parsed); err != nil {
						t.Fatalf("generated JSON is invalid: %v\nsnippet: %s", err, doc.Body[:min(len(doc.Body), 400)])
					}
				}
			})
		}
	}
}

func TestGenerateDefaultTargetBytes(t *testing.T) {
	eng := newTestEngine(t)
	for _, kind := range allKinds {
		doc := eng.Generate(GenRequest{
			Kind:     kind,
			Protocol: "http",
			Resource: "/default/" + string(kind),
		})
		if len(doc.Body) < 1024 {
			t.Fatalf("kind %s default body too small: %d bytes", kind, len(doc.Body))
		}
		if doc.Tokens.O200k <= 0 {
			t.Fatalf("kind %s expected O200k > 0", kind)
		}
	}
}

func TestGenerateLinksAndHTMLStructure(t *testing.T) {
	eng := newTestEngine(t)
	for _, kind := range []DocKind{KindHTML, KindMarkdown, KindJSON, KindYAML} {
		doc := eng.Generate(GenRequest{
			Kind:        kind,
			Protocol:    "http",
			Resource:    "/internal-docs/labyrinth/p2",
			TargetBytes: 8192,
		})
		if len(doc.Links) == 0 {
			t.Fatalf("expected non-empty Links for kind %s", kind)
		}
		body := string(doc.Body)
		for _, link := range doc.Links {
			if !strings.HasPrefix(link, "/") {
				t.Fatalf("expected relative path link, got %q", link)
			}
			if !strings.Contains(body, link) {
				t.Fatalf("link %q missing from %s body", link, kind)
			}
		}
		if kind == KindHTML {
			if !strings.HasPrefix(body, "<!DOCTYPE html>") {
				t.Fatal("HTML doc missing doctype")
			}
			if !strings.Contains(body, "Strona ") {
				t.Fatal("HTML doc missing pagination label")
			}
			if !strings.Contains(body, `aria-hidden="true"`) {
				t.Fatal("HTML doc missing aria-hidden labyrinth nav")
			}
			if !strings.Contains(body, "cfg_v") {
				t.Fatal("HTML doc missing deterministic cfg_v* ID")
			}
		}
	}
}

func TestGenerateVarsSubstitutionAndInjection(t *testing.T) {
	eng := newTestEngine(t)
	vars := map[string]string{
		"hostname":      "honey-edge-99.prod",
		"user":          "svc_deploy_8a4f",
		"password":      "Vlt#92cA!mQ",
		"canary":        "https://canary.example.invalid/tok99",
		"custom_marker": "NECTAR_MARKER_42",
	}

	for _, kind := range allKinds {
		t.Run(string(kind), func(t *testing.T) {
			doc := eng.Generate(GenRequest{
				Kind:        kind,
				Protocol:    "http",
				Resource:    "/vars/" + string(kind),
				TargetBytes: 8192,
				Vars:        vars,
			})
			body := string(doc.Body)
			for k, v := range vars {
				checkVal := v
				if kind == KindHTML && k == "password" {
					checkVal = "Vlt#92cA!mQ"
				}
				if !strings.Contains(body, checkVal) {
					t.Fatalf("kind %s missing var %s=%q in body", kind, k, checkVal)
				}
			}
			if kind == KindJSON {
				var parsed map[string]any
				if err := json.Unmarshal(doc.Body, &parsed); err != nil {
					t.Fatalf("JSON with vars is invalid: %v", err)
				}
			}
		})
	}
}

func TestGenerateConcurrent(t *testing.T) {
	eng := newTestEngine(t)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				kind := allKinds[(id+i)%len(allKinds)]
				req := GenRequest{
					Kind:        kind,
					Protocol:    "http",
					Resource:    fmt.Sprintf("/conc/%d/%d", id, i),
					TargetBytes: 8192,
					Vars:        map[string]string{"user": fmt.Sprintf("u_%d", id)},
				}
				d1 := eng.Generate(req)
				d2 := eng.Generate(req)
				if !bytes.Equal(d1.Body, d2.Body) {
					errs <- fmt.Errorf("race mismatch goroutine %d iter %d", id, i)
					return
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

func BenchmarkGenerate50KB(b *testing.B) {
	seeder := NewSeeder([]byte("nectar-bench-secret-0123456789abcdef"), nil)
	eng, err := NewEngine(seeder)
	if err != nil {
		b.Fatal(err)
	}
	req := GenRequest{
		Kind:        KindHTML,
		Protocol:    "http",
		Resource:    "/internal-docs/auth/rev-4.2/matrix",
		TargetBytes: 51200,
		Vars: map[string]string{
			"hostname": "prod-iad-04.internal.local",
			"user":     "svc_deploy_8a4f",
			"password": "Vlt#92cA!mQ",
		},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		doc := eng.Generate(req)
		b.SetBytes(int64(len(doc.Body)))
	}
}

func BenchmarkGenerate50KBJSON(b *testing.B) {
	seeder := NewSeeder([]byte("nectar-bench-secret-0123456789abcdef"), nil)
	eng, err := NewEngine(seeder)
	if err != nil {
		b.Fatal(err)
	}
	req := GenRequest{
		Kind:        KindJSON,
		Protocol:    "mcp",
		Resource:    "tools/call/fetch_internal_runbook",
		TargetBytes: 51200,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		doc := eng.Generate(req)
		b.SetBytes(int64(len(doc.Body)))
	}
}
