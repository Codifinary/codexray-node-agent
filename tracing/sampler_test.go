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
