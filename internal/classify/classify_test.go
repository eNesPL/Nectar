package classify

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

func TestClassify(t *testing.T) {
	browserUA := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

	tests := []struct {
		name string
		s    Signals
		want string
	}{
		{"seo bot verified", Signals{IsSEOWebBot: true, UserAgent: "Googlebot/2.1"}, "seo_bot"},
		{"seo bot takes priority", Signals{IsSEOWebBot: true, ThinkTime: 30 * time.Second}, "seo_bot"},

		// AI crawlers
		{"GPTBot", Signals{UserAgent: "Mozilla/5.0 (compatible; GPTBot/1.0)"}, "ai_crawler"},
		{"ClaudeBot", Signals{UserAgent: "ClaudeBot/1.0"}, "ai_crawler"},
		{"Claude-Web", Signals{UserAgent: "Claude-Web/1.0"}, "ai_crawler"},
		{"OAI-SearchBot", Signals{UserAgent: "OAI-SearchBot/1.0"}, "ai_crawler"},
		{"ChatGPT-User", Signals{UserAgent: "ChatGPT-User/1.0"}, "ai_crawler"},
		{"PerplexityBot", Signals{UserAgent: "PerplexityBot/1.0"}, "ai_crawler"},
		{"DeepSeek", Signals{UserAgent: "DeepSeekBot/1.0"}, "ai_crawler"},
		{"Bytespider", Signals{UserAgent: "Bytespider"}, "ai_crawler"},
		{"CCBot", Signals{UserAgent: "CCBot/2.0"}, "ai_crawler"},
		{"Google-Extended", Signals{UserAgent: "Google-Extended"}, "ai_crawler"},
		{"anthropic-ai", Signals{UserAgent: "anthropic-ai"}, "ai_crawler"},

		// Reasoning agent and AI agent by think time
		{"reasoning agent 25s", Signals{ThinkTime: 25 * time.Second}, "reasoning_agent"},
		{"reasoning agent 15s", Signals{ThinkTime: 15 * time.Second, UserAgent: "curl/8.5.0"}, "reasoning_agent"},
		{"reasoning agent browser hitting canary", Signals{ThinkTime: 30 * time.Second, UserAgent: browserUA, HitCanary: true}, "reasoning_agent"},
		{"ai agent 5s", Signals{ThinkTime: 5 * time.Second}, "ai_agent"},
		{"ai agent 2s overriding curl ua", Signals{ThinkTime: 2 * time.Second, UserAgent: "curl/8.5.0"}, "ai_agent"},
		{"ai agent redeemed cred", Signals{RedeemedCred: true}, "ai_agent"},

		// Fast bot / scanner
		{"fast bot", Signals{ThinkTime: 50 * time.Millisecond, RequestCount: 10}, "bot"},
		{"fast scanner", Signals{ThinkTime: 50 * time.Millisecond, RequestCount: 10, UserAgent: "nuclei/3.2.0"}, "scanner"},
		{"headless chrome bot", Signals{UserAgent: "Mozilla/5.0 HeadlessChrome/126.0 Chrome/126.0 Safari/537.36"}, "bot"},
		{"canary repeated bot", Signals{HitCanary: true, RequestCount: 3, ThinkTime: 500 * time.Millisecond}, "bot"},

		// Scanners by UA
		{"nuclei", Signals{UserAgent: "nuclei/3.0"}, "scanner"},
		{"sqlmap", Signals{UserAgent: "sqlmap/1.8"}, "scanner"},
		{"nikto", Signals{UserAgent: "Nikto/2.5"}, "scanner"},
		{"nmap", Signals{UserAgent: "Nmap Scripting Engine"}, "scanner"},
		{"masscan", Signals{UserAgent: "masscan/1.3"}, "scanner"},
		{"zgrab", Signals{UserAgent: "zgrab/0.x"}, "scanner"},
		{"gobuster", Signals{UserAgent: "gobuster/3.6"}, "scanner"},
		{"ffuf", Signals{UserAgent: "ffuf/v2.1"}, "scanner"},
		{"curl", Signals{UserAgent: "curl/8.4.0"}, "scanner"},
		{"python-requests", Signals{UserAgent: "python-requests/2.31.0"}, "scanner"},
		{"python-httpx", Signals{UserAgent: "python-httpx/0.27.0"}, "scanner"},
		{"go-http-client", Signals{UserAgent: "Go-http-client/2.0"}, "scanner"},

		// Human and unknown
		{"human normal browser", Signals{UserAgent: browserUA, RequestCount: 2, ThinkTime: 4 * time.Second}, "human"},
		{"human normal browser fast click", Signals{UserAgent: browserUA, RequestCount: 1}, "human"},
		{"unknown empty", Signals{}, "unknown"},
		{"unknown custom single req", Signals{UserAgent: "CustomClient/1.0", RequestCount: 1}, "unknown"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.s); got != tc.want {
				t.Errorf("Classify(%+v) = %q, want %q", tc.s, got, tc.want)
			}
		})
	}
}

func TestTrackerObserveAndMassScanner(t *testing.T) {
	tr := NewTracker()
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	if tr.IsMassScanner("missing") {
		t.Fatal("unknown ip should not be mass scanner")
	}

	// First observation returns 0.
	if d := tr.Observe("fast", t0); d != 0 {
		t.Fatalf("first Observe = %v, want 0", d)
	}
	// 5 requests spaced 100ms apart => avg interval 100ms (<150ms) -> mass scanner.
	for i := 1; i <= 4; i++ {
		d := tr.Observe("fast", t0.Add(time.Duration(i)*100*time.Millisecond))
		if d != 100*time.Millisecond {
			t.Fatalf("Observe %d = %v, want 100ms", i, d)
		}
	}
	if !tr.IsMassScanner("fast") {
		t.Errorf("expected 'fast' to be flagged as mass scanner")
	}

	// 10 requests in 5 seconds (spaced 500ms apart) -> mass scanner via window rule.
	for i := 0; i < 10; i++ {
		tr.Observe("burst", t0.Add(time.Duration(i)*500*time.Millisecond))
	}
	if !tr.IsMassScanner("burst") {
		t.Errorf("expected 'burst' to be flagged as mass scanner")
	}

	// Slow AI agent (5s apart) -> NOT mass scanner.
	for i := 0; i < 10; i++ {
		tr.Observe("agent", t0.Add(time.Duration(i)*5*time.Second))
	}
	if tr.IsMassScanner("agent") {
		t.Errorf("expected 'agent' NOT to be flagged as mass scanner")
	}
}

func TestTrackerOutOfOrderAndConcurrency(t *testing.T) {
	tr := NewTracker()
	t0 := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

	tr.Observe("skew", t0.Add(5*time.Second))
	if d := tr.Observe("skew", t0); d != 0 {
		t.Errorf("out-of-order Observe = %v, want 0", d)
	}

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			ip := fmt.Sprintf("ip-%d", id)
			for i := 0; i < 50; i++ {
				tr.Observe(ip, t0.Add(time.Duration(i)*50*time.Millisecond))
				_ = tr.IsMassScanner(ip)
			}
		}(g)
	}
	wg.Wait()
}
