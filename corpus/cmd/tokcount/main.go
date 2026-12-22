// Command tokcount compiles corpus source files in corpus/src/ into
// internal/core/corpusdata/blocks.json with pre-computed multi-tokenizer counts.
// It uses tiktoken-go-loader's offline embedded assets (no network calls).
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/pkoukk/tiktoken-go"
	tiktoken_loader "github.com/pkoukk/tiktoken-go-loader"
	"gopkg.in/yaml.v3"
)

const (
	claudeRatio = 1.10
	spRatio     = 1.15
)

var validKinds = map[string]bool{
	"html":     true,
	"json":     true,
	"yaml":     true,
	"log":      true,
	"config":   true,
	"markdown": true,
	"text":     true,
	"sql":      true,
	"netcli":   true,
}

var placeholderRE = regexp.MustCompile(`\{\{[a-zA-Z0-9_]+\}\}`)

type srcBlock struct {
	ID       string `json:"id"`
	Kind     string `json:"kind"`
	Category string `json:"category"`
	Title    string `json:"title"`
	Body     string `json:"body"`
}

type tokenCounts struct {
	O200k  int64 `json:"o200k"`
	Claude int64 `json:"claude"`
	SP     int64 `json:"sp"`
}

type compiledBlock struct {
	ID       string      `json:"id"`
	Kind     string      `json:"kind"`
	Category string      `json:"category"`
	Title    string      `json:"title"`
	Body     string      `json:"body"`
	Tokens   tokenCounts `json:"tokens"`
}

type compiledCorpus struct {
	Version     int             `json:"version"`
	Tokenizer   string          `json:"tokenizer"`
	Estimated   bool            `json:"estimated"`
	ClaudeRatio float64         `json:"claude_ratio"`
	SPRatio     float64         `json:"sp_ratio"`
	Blocks      []compiledBlock `json:"blocks"`
}

func loadTokenizer() (*tiktoken.Tiktoken, string) {
	tiktoken.SetBpeLoader(tiktoken_loader.NewOfflineLoader())
	for _, name := range []string{"o200k_base", "cl100k_base"} {
		enc, err := tiktoken.GetEncoding(name)
		if err == nil {
			log.Printf("loaded offline tiktoken encoding: %s", name)
			return enc, name
		}
		log.Printf("warning: failed to load offline encoding %s: %v", name, err)
	}
	log.Printf("warning: falling back to heuristic token estimator (chars/2.4)")
	return nil, "heuristic_chars_div_2.4"
}

func countO200k(enc *tiktoken.Tiktoken, text string) int64 {
	if text == "" {
		return 0
	}
	if enc != nil {
		n := int64(len(enc.EncodeOrdinary(text)))
		if n < 1 {
			return 1
		}
		return n
	}
	// Heuristic tuned for dense technical text (~2.4 chars/token).
	n := int64((float64(len(text)) / 2.4) + 0.5)
	if n < 1 {
		return 1
	}
	return n
}

func main() {
	srcDir := flag.String("src", "corpus/src", "directory containing source JSON corpus files")
	outFile := flag.String("out", "internal/core/corpusdata/blocks.json", "output compiled corpus JSON path")
	flag.Parse()

	entries, err := os.ReadDir(*srcDir)
	if err != nil {
		log.Fatalf("read src dir %s: %v", *srcDir, err)
	}

	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			files = append(files, filepath.Join(*srcDir, e.Name()))
		}
	}
	sort.Strings(files)
	if len(files) == 0 {
		log.Fatalf("no .json files found in %s", *srcDir)
	}

	seenIDs := make(map[string]string)
	var all []srcBlock

	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			log.Fatalf("read %s: %v", f, err)
		}
		var blocks []srcBlock
		if err := json.Unmarshal(raw, &blocks); err != nil {
			log.Fatalf("parse %s: %v", f, err)
		}
		for _, b := range blocks {
			if b.ID == "" || b.Kind == "" || b.Body == "" {
				log.Fatalf("%s: block missing id/kind/body: %+v", f, b.ID)
			}
			if !validKinds[b.Kind] {
				log.Fatalf("%s: block %s has invalid kind %q", f, b.ID, b.Kind)
			}
			if prev, dup := seenIDs[b.ID]; dup {
				log.Fatalf("%s: duplicate block id %q (already in %s)", f, b.ID, prev)
			}
			seenIDs[b.ID] = f

			// Validate structured block formats with placeholder substitution.
			probe := placeholderRE.ReplaceAllString(b.Body, "placeholder")
			switch b.Kind {
			case "json":
				var tmp any
				if err := json.Unmarshal([]byte(probe), &tmp); err != nil {
					log.Fatalf("%s: block %s invalid JSON: %v\nbody: %s", f, b.ID, err, b.Body)
				}
			case "yaml":
				var tmp any
				if err := yaml.Unmarshal([]byte(probe), &tmp); err != nil {
					log.Fatalf("%s: block %s invalid YAML: %v\nbody: %s", f, b.ID, err, b.Body)
				}
			}

			all = append(all, b)
		}
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].Kind != all[j].Kind {
			return all[i].Kind < all[j].Kind
		}
		return all[i].ID < all[j].ID
	})

	enc, tokName := loadTokenizer()

	compiled := compiledCorpus{
		Version:     1,
		Tokenizer:   tokName,
		Estimated:   true,
		ClaudeRatio: claudeRatio,
		SPRatio:     spRatio,
		Blocks:      make([]compiledBlock, 0, len(all)),
	}

	kindCount := make(map[string]int)
	var totalBytes int64
	var totalO200k int64

	for _, b := range all {
		o := countO200k(enc, b.Body)
		tc := tokenCounts{
			O200k:  o,
			Claude: int64(float64(o) * claudeRatio),
			SP:     int64(float64(o) * spRatio),
		}
		compiled.Blocks = append(compiled.Blocks, compiledBlock{
			ID:       b.ID,
			Kind:     b.Kind,
			Category: b.Category,
			Title:    b.Title,
			Body:     b.Body,
			Tokens:   tc,
		})
		kindCount[b.Kind]++
		totalBytes += int64(len(b.Body))
		totalO200k += o
	}

	if err := os.MkdirAll(filepath.Dir(*outFile), 0o755); err != nil {
		log.Fatalf("mkdir %s: %v", filepath.Dir(*outFile), err)
	}
	outBytes, err := json.MarshalIndent(compiled, "", "  ")
	if err != nil {
		log.Fatalf("marshal output: %v", err)
	}
	outBytes = append(outBytes, '\n')
	if err := os.WriteFile(*outFile, outBytes, 0o644); err != nil {
		log.Fatalf("write %s: %v", *outFile, err)
	}

	avgCharsPerTok := 0.0
	if totalO200k > 0 {
		avgCharsPerTok = float64(totalBytes) / float64(totalO200k)
	}
	fmt.Printf("compiled %d blocks (%d bytes, %d o200k tokens, %.2f chars/token) -> %s\n",
		len(compiled.Blocks), totalBytes, totalO200k, avgCharsPerTok, *outFile)
	var kinds []string
	for k := range kindCount {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Printf("  %-10s %d blocks\n", k, kindCount[k])
	}
}
