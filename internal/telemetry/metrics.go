package telemetry

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	registry = prometheus.NewRegistry()

	tokensBurnedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_tokens_burned_total",
			Help: "Total tokens burned by attackers, partitioned by protocol, tokenizer, and actor class.",
		},
		[]string{"protocol", "tokenizer", "actor_class"},
	)

	estimatedUSDBurnedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_estimated_usd_burned_total",
			Help: "Estimated USD burned by attackers, partitioned by model pricing tier.",
		},
		[]string{"tier"},
	)

	costAsymmetryRatio = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "nectar_cost_asymmetry_ratio",
			Help: "Current ratio between attacker inference cost and defender serving cost.",
		},
	)

	tokenDensityPerKB = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "nectar_token_density_per_kb",
			Help: "Tokens per kilobyte for generated templates.",
		},
		[]string{"template"},
	)

	sessionThinkTimeSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "nectar_session_think_time_seconds",
			Help:    "Observed inter-request or inter-command think time in seconds.",
			Buckets: []float64{0.2, 1, 3, 10, 30, 90},
		},
		[]string{"protocol"},
	)

	crossProtocolHopsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_cross_protocol_hops_total",
			Help: "Total observed cross-protocol campaign hops.",
		},
		[]string{"from_proto", "to_proto", "trigger"},
	)

	honeyCredRedeemedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_honey_cred_redeemed_total",
			Help: "Total honey credentials redeemed across protocols.",
		},
		[]string{"source_proto", "target_proto"},
	)

	sshCommandsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_ssh_commands_total",
			Help: "Total SSH/shell commands classified by category.",
		},
		[]string{"cmd_category"},
	)

	dbQueriesTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_db_queries_total",
			Help: "Total emulated database queries by engine and query class.",
		},
		[]string{"engine", "query_class"},
	)

	sessionIntentDetectedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_session_intent_detected_total",
			Help: "Total session intents detected with MITRE ATT&CK technique tags.",
		},
		[]string{"intent", "mitre_technique"},
	)

	authAttemptsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_auth_attempts_total",
			Help: "Total authentication attempts by protocol, username class, and result.",
		},
		[]string{"protocol", "username_class", "result"},
	)

	canaryHitsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_canary_hits_total",
			Help: "Total canary trap hits by source.",
		},
		[]string{"source"},
	)

	labyrinthDepth = prometheus.NewHistogram(
		prometheus.HistogramOpts{
			Name:    "nectar_labyrinth_depth",
			Help:    "Distribution of labyrinth traversal depth.",
			Buckets: []float64{1, 2, 3, 5, 8, 13, 21, 34, 55},
		},
	)

	streamCompletionRatio = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "nectar_stream_completion_ratio",
			Help:    "Distribution of streamed response completion ratio (0..1).",
			Buckets: []float64{0.1, 0.25, 0.5, 0.75, 0.85, 0.95, 1.0},
		},
		[]string{"protocol"},
	)

	clientAbortTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_client_abort_total",
			Help: "Total client stream terminations by protocol and reason.",
		},
		[]string{"protocol", "reason"},
	)

	falsePositiveSuspectTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "nectar_false_positive_suspect_total",
			Help: "Total suspected false-positive hits from benign crawlers or humans.",
		},
		[]string{"signal"},
	)

	activeConnections = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "nectar_active_connections",
			Help: "Currently active honeypot connections by protocol.",
		},
		[]string{"protocol"},
	)

	buildInfo = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Name: "nectar_build_info",
			Help: "Static build and persona information (always 1).",
		},
		[]string{"version", "persona"},
	)

	ringbufferDroppedTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "nectar_ringbuffer_dropped_total",
			Help: "Total telemetry events dropped because the ring buffer was full.",
		},
	)

	dbSizeBytes = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Name: "nectar_db_size_bytes",
			Help: "Current SQLite database size on disk in bytes (including WAL/SHM).",
		},
	)
)

func init() {
	registry.MustRegister(
		tokensBurnedTotal,
		estimatedUSDBurnedTotal,
		costAsymmetryRatio,
		tokenDensityPerKB,
		sessionThinkTimeSeconds,
		crossProtocolHopsTotal,
		honeyCredRedeemedTotal,
		sshCommandsTotal,
		dbQueriesTotal,
		sessionIntentDetectedTotal,
		authAttemptsTotal,
		canaryHitsTotal,
		labyrinthDepth,
		streamCompletionRatio,
		clientAbortTotal,
		falsePositiveSuspectTotal,
		activeConnections,
		buildInfo,
		ringbufferDroppedTotal,
		dbSizeBytes,
	)
}

func normLabel(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

// MetricsHandler returns an HTTP handler exposing Prometheus /metrics on an isolated registry.
func MetricsHandler() http.Handler {
	return promhttp.HandlerFor(registry, promhttp.HandlerOpts{})
}

// IncTokensBurned adds n to nectar_tokens_burned_total.
func IncTokensBurned(protocol, tokenizer, actorClass string, n int64) {
	if n <= 0 {
		return
	}
	tokensBurnedTotal.WithLabelValues(normLabel(protocol), normLabel(tokenizer), normLabel(actorClass)).Add(float64(n))
}

// AddEstimatedUSD adds usd to nectar_estimated_usd_burned_total.
func AddEstimatedUSD(tier string, usd float64) {
	if usd <= 0 {
		return
	}
	estimatedUSDBurnedTotal.WithLabelValues(normLabel(tier)).Add(usd)
}

// SetCostAsymmetry sets nectar_cost_asymmetry_ratio.
func SetCostAsymmetry(ratio float64) {
	costAsymmetryRatio.Set(ratio)
}

// SetTokenDensity sets nectar_token_density_per_kb for a template.
func SetTokenDensity(template string, perKB float64) {
	tokenDensityPerKB.WithLabelValues(normLabel(template)).Set(perKB)
}

// ObserveThinkTime records a think-time observation in seconds.
func ObserveThinkTime(protocol string, seconds float64) {
	if seconds < 0 {
		return
	}
	sessionThinkTimeSeconds.WithLabelValues(normLabel(protocol)).Observe(seconds)
}

// IncCrossProtoHop increments nectar_cross_protocol_hops_total.
func IncCrossProtoHop(fromProto, toProto, trigger string) {
	crossProtocolHopsTotal.WithLabelValues(normLabel(fromProto), normLabel(toProto), normLabel(trigger)).Inc()
}

// IncHoneyCredRedeemed increments nectar_honey_cred_redeemed_total.
func IncHoneyCredRedeemed(sourceProto, targetProto string) {
	honeyCredRedeemedTotal.WithLabelValues(normLabel(sourceProto), normLabel(targetProto)).Inc()
}

// IncSSHCommand increments nectar_ssh_commands_total.
func IncSSHCommand(cmdCategory string) {
	sshCommandsTotal.WithLabelValues(normLabel(cmdCategory)).Inc()
}

// IncDBQuery increments nectar_db_queries_total.
func IncDBQuery(engine, queryClass string) {
	dbQueriesTotal.WithLabelValues(normLabel(engine), normLabel(queryClass)).Inc()
}

// IncIntent increments nectar_session_intent_detected_total.
func IncIntent(intent, mitreTechnique string) {
	sessionIntentDetectedTotal.WithLabelValues(normLabel(intent), normLabel(mitreTechnique)).Inc()
}

// IncAuthAttempt increments nectar_auth_attempts_total.
func IncAuthAttempt(protocol, usernameClass, result string) {
	authAttemptsTotal.WithLabelValues(normLabel(protocol), normLabel(usernameClass), normLabel(result)).Inc()
}

// IncCanaryHit increments nectar_canary_hits_total.
func IncCanaryHit(source string) {
	canaryHitsTotal.WithLabelValues(normLabel(source)).Inc()
}

// ObserveDepth records a labyrinth depth observation.
func ObserveDepth(depth int) {
	if depth < 0 {
		return
	}
	labyrinthDepth.Observe(float64(depth))
}

// ObserveStreamCompletion records a stream completion ratio observation in [0, 1].
func ObserveStreamCompletion(protocol string, ratio float64) {
	if ratio < 0 {
		ratio = 0
	} else if ratio > 1 {
		ratio = 1
	}
	streamCompletionRatio.WithLabelValues(normLabel(protocol)).Observe(ratio)
}

// IncClientAbort increments nectar_client_abort_total.
func IncClientAbort(protocol, reason string) {
	clientAbortTotal.WithLabelValues(normLabel(protocol), normLabel(reason)).Inc()
}

// IncFalsePositive increments nectar_false_positive_suspect_total.
func IncFalsePositive(signal string) {
	falsePositiveSuspectTotal.WithLabelValues(normLabel(signal)).Inc()
}

// AddActiveConn adds delta (positive or negative) to nectar_active_connections.
func AddActiveConn(protocol string, delta float64) {
	activeConnections.WithLabelValues(normLabel(protocol)).Add(delta)
}

// SetBuildInfo sets nectar_build_info{version, persona} to 1.
func SetBuildInfo(version, persona string) {
	buildInfo.WithLabelValues(normLabel(version), normLabel(persona)).Set(1)
}

// IncRingDropped increments nectar_ringbuffer_dropped_total.
func IncRingDropped() {
	ringbufferDroppedTotal.Inc()
}

// SetDBSize sets nectar_db_size_bytes.
func SetDBSize(bytes int64) {
	if bytes < 0 {
		bytes = 0
	}
	dbSizeBytes.Set(float64(bytes))
}
