package tracing

import (
	"context"
	"encoding/binary"
	"fmt"
	"strings"

	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
)

// randomnessBits are the trace id's low bits that OpenTelemetry consistent probability sampling reads.
const randomnessBits = 56

// thresholdSampler keeps a span when its trace id's randomness reaches threshold, so it keeps about rate of
// them, and writes the threshold to the span's TraceState ("ot=th:"), from which the backend counts the
// spans each kept one stands for.
type thresholdSampler struct {
	threshold uint64
	ot        string
}

func newThresholdSampler(rate float64) thresholdSampler {
	switch {
	case rate >= 1:
		return thresholdSampler{}
	case rate <= 0:
		return thresholdSampler{threshold: 1 << randomnessBits}
	}
	threshold := uint64((1 - rate) * (1 << randomnessBits))
	digits := strings.TrimRight(fmt.Sprintf("%014x", threshold), "0")
	if digits == "" {
		digits = "0"
	}
	return thresholdSampler{threshold: threshold, ot: "th:" + digits}
}

// forcedSamplingKey marks a span's start context: adaptive sampling keeps the span whatever the rate.
type forcedSamplingKey struct{}

func withForcedSampling(ctx context.Context) context.Context {
	return context.WithValue(ctx, forcedSamplingKey{}, true)
}

func (s thresholdSampler) ShouldSample(p sdktrace.SamplingParameters) sdktrace.SamplingResult {
	state := trace.SpanContextFromContext(p.ParentContext).TraceState()
	if p.ParentContext != nil && p.ParentContext.Value(forcedSamplingKey{}) != nil {
		// Kept whatever the rate, so it stands only for itself: no threshold.
		return sdktrace.SamplingResult{Decision: sdktrace.RecordAndSample, Tracestate: state}
	}
	if binary.BigEndian.Uint64(p.TraceID[8:])&(1<<randomnessBits-1) < s.threshold {
		return sdktrace.SamplingResult{Decision: sdktrace.Drop, Tracestate: state}
	}
	if s.ot != "" {
		if withThreshold, err := state.Insert("ot", s.ot); err == nil {
			state = withThreshold
		}
	}
	return sdktrace.SamplingResult{Decision: sdktrace.RecordAndSample, Tracestate: state}
}

func (s thresholdSampler) Description() string {
	return fmt.Sprintf("ThresholdSampler{%s}", s.ot)
}
