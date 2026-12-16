package tracing

import (
	"encoding/binary"
	"strconv"
	"testing"
	"time"

	"github.com/codifinary/codexray-node-agent/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"
)

func traceIDWithRandomness(randomness uint64) trace.TraceID {
	var id trace.TraceID
	binary.BigEndian.PutUint64(id[8:], randomness)
	return id
}

// adjustedCount is how the backend counts a span from its threshold (otelAdjustedCountExpr).
func adjustedCount(t *testing.T, ot string) float64 {
	digits := ot[len("th:"):]
	for len(digits) < 14 {
		digits += "0"
	}
	threshold, err := strconv.ParseUint(digits, 16, 64)
	require.NoError(t, err)
	return float64(uint64(1)<<56) / float64(uint64(1)<<56-threshold)
}

func TestThresholdSamplerWritesTheRateTheBackendCounts(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rate      float64
		wantOt    string
		wantCount float64
	}{
		{"one percent", 0.01, "th:fd70a3d70a3d7", 100},
		{"a quarter", 0.25, "th:c", 4},
		{"everything", 1, "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sampler := newThresholdSampler(tc.rate)
			kept := sampler.ShouldSample(sdktrace.SamplingParameters{TraceID: traceIDWithRandomness(1<<56 - 1)})
			require.Equal(t, sdktrace.RecordAndSample, kept.Decision)
			assert.Equal(t, tc.wantOt, kept.Tracestate.Get("ot"))
			if tc.wantOt != "" {
				assert.InDelta(t, tc.wantCount, adjustedCount(t, tc.wantOt), 1e-6)
			}
		})
	}
}

func TestThresholdSamplerKeepsAboutItsRate(t *testing.T) {
	sampler := newThresholdSampler(0.01)
	kept := 0
	const spans = 100000
	for i := uint64(0); i < spans; i++ {
		if sampler.ShouldSample(sdktrace.SamplingParameters{TraceID: traceIDWithRandomness(i * ((1 << 56) / spans))}).Decision == sdktrace.RecordAndSample {
			kept++
		}
	}
	assert.InDelta(t, 1000, kept, 1)
	assert.Equal(t, sdktrace.Drop, newThresholdSampler(0).ShouldSample(sdktrace.SamplingParameters{TraceID: traceIDWithRandomness(1<<56 - 1)}).Decision)
}

func TestRequestSpansCarryTheirThreshold(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder), sdktrace.WithSampler(newThresholdSampler(0.25)))
	request := (&Tracer{otel: provider.Tracer("test")}).NewTrace(common.HostPortWithEmptyIP("web", 80))
	for i := 0; i < 400; i++ {
		request.HttpRequest("GET", "/work", 200, time.Millisecond)
	}
	spans := recorder.Ended()
	assert.InDelta(t, 100, len(spans), 40)
	for _, span := range spans {
		assert.Equal(t, "th:c", span.SpanContext().TraceState().Get("ot"))
	}
}

func TestSamplerForcesOnlyWhenAdaptive(t *testing.T) {
	s := sampler{rate: 0.1, slow: 500 * time.Millisecond}
	_, forced := s.forced(10*time.Millisecond, true)
	assert.False(t, forced, "without adaptive sampling, errors get no special treatment")
	_, forced = s.forced(5*time.Second, false)
	assert.False(t, forced, "nor do slow spans")

	s.adaptive = true
	reason, forced := s.forced(10*time.Millisecond, true)
	assert.True(t, forced)
	assert.Equal(t, "error", reason, "every error span is kept")
	reason, forced = s.forced(501*time.Millisecond, false)
	assert.True(t, forced)
	assert.Equal(t, "slow", reason, "every span slower than the threshold is kept")
	_, forced = s.forced(500*time.Millisecond, false)
	assert.False(t, forced, "exactly the threshold is not 'more than' it")
	_, forced = s.forced(10*time.Millisecond, false)
	assert.False(t, forced, "fast successful spans fall back to the rate")
}

func TestNewSamplerValidation(t *testing.T) {
	s := newSampler(1.5, true, 0)
	assert.Equal(t, 1.0, s.rate)
	assert.Equal(t, 500*time.Millisecond, s.slow)
	assert.True(t, s.adaptive)
}

// Adaptive sampling at rate 0: fast successful spans are all dropped, error and slow spans are all
// kept, and a kept one carries no threshold since it stands only for itself.
func TestForcedSpansKeptWithoutThreshold(t *testing.T) {
	previous := traceSampler
	t.Cleanup(func() { traceSampler = previous })
	traceSampler = sampler{rate: 0, adaptive: true, slow: 500 * time.Millisecond}

	recorder := tracetest.NewSpanRecorder()
	provider := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder), sdktrace.WithSampler(newThresholdSampler(traceSampler.rate)))
	request := (&Tracer{otel: provider.Tracer("test")}).NewTrace(common.HostPortWithEmptyIP("web", 80))
	for i := 0; i < 50; i++ {
		request.HttpRequest("GET", "/fast", 200, time.Millisecond)
	}
	request.HttpRequest("GET", "/error", 500, time.Millisecond)
	request.HttpRequest("GET", "/slow", 200, time.Second)

	spans := recorder.Ended()
	require.Len(t, spans, 2)
	for _, span := range spans {
		assert.Equal(t, "", span.SpanContext().TraceState().Get("ot"))
	}
}
