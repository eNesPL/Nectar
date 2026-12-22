package telemetry

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMetricsHandlerExposesAllRequiredMetrics(t *testing.T) {
	IncTokensBurned("http", "o200k", "ai_agent", 100)
	AddEstimatedUSD("frontier", 0.05)
	SetCostAsymmetry(12000)
	SetTokenDensity("html_docs", 310.5)
	ObserveThinkTime("ssh", 4.2)
	IncCrossProtoHop("http", "ssh", "honey_cred")
	IncHoneyCredRedeemed("http", "ssh")
	IncSSHCommand("recon")
	IncDBQuery("postgres", "dump")
	IncIntent("download_attempt", "T1105")
	IncAuthAttempt("ssh", "honey_cred", "accepted")
	IncCanaryHit("dns")
	ObserveDepth(5)
	ObserveStreamCompletion("http", 0.92)
	IncClientAbort("http", "completed")
	IncFalsePositive("googlebot_rdns")
	AddActiveConn("ssh", 1)
	SetBuildInfo("0.1.0", "ai-cloud-node")
	IncRingDropped()
	SetDBSize(4096)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rec := httptest.NewRecorder()
	MetricsHandler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	body := rec.Body.String()

	required := []string{
		"nectar_tokens_burned_total",
		"nectar_estimated_usd_burned_total",
		"nectar_cost_asymmetry_ratio",
		"nectar_token_density_per_kb",
		"nectar_session_think_time_seconds",
		"nectar_cross_protocol_hops_total",
		"nectar_honey_cred_redeemed_total",
		"nectar_ssh_commands_total",
		"nectar_db_queries_total",
		"nectar_session_intent_detected_total",
		"nectar_auth_attempts_total",
		"nectar_canary_hits_total",
		"nectar_labyrinth_depth",
		"nectar_stream_completion_ratio",
		"nectar_client_abort_total",
		"nectar_false_positive_suspect_total",
		"nectar_active_connections",
		"nectar_build_info",
		"nectar_ringbuffer_dropped_total",
		"nectar_db_size_bytes",
	}
	for _, name := range required {
		if !strings.Contains(body, name) {
			t.Errorf("missing metric %q in /metrics output", name)
		}
	}

	// Ensure forbidden high-cardinality labels are never exported.
	for _, bad := range []string{`ip="`, `src_ip="`, `url="`} {
		if strings.Contains(body, bad) {
			t.Errorf("found forbidden high-cardinality label %s in /metrics output", bad)
		}
	}
}
