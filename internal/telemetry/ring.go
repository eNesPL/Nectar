package telemetry

import "context"

// Ring is a non-blocking drop-on-full event ring buffer.
type Ring struct{}

func NewRing(size int, flush func([]Event)) *Ring { panic("TODO") }
func (r *Ring) Emit(ev Event)                     { panic("TODO") }
func (r *Ring) Run(ctx context.Context)           { panic("TODO") }
func (r *Ring) Dropped() uint64                   { panic("TODO") }
