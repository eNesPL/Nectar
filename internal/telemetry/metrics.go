package telemetry

import "net/http"

// MetricsHandler returns an HTTP handler exposing Prometheus /metrics on an isolated registry.
func MetricsHandler() http.Handler { panic("TODO") }
