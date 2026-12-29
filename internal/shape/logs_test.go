package shape

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/telemetry"
)

func TestGroupLines(t *testing.T) {
	base := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	var lines []api.LogLine
	for i := range 30 {
		text := fmt.Sprintf("level=error msg=\"connection timeout\" waited_ms=%d request=r%d", i*7, i)
		if i%3 == 0 {
			text = fmt.Sprintf("level=info msg=\"request completed\" path=/items/%d status=200", i)
		}
		lines = append(lines, api.LogLine{Time: base.Add(-time.Duration(i) * time.Second), Line: text})
	}
	lines = append(lines, api.LogLine{Time: base, Line: strings.Repeat("payload ", maxTokens+1)})

	g := GroupLines(lines, 310)
	if len(g.Groups) != 2 {
		t.Fatalf("groups = %+v", g.Groups)
	}
	first := g.Groups[0]
	if first.SampleCount != 20 || first.EstimatedCount != 200 || !strings.Contains(first.Pattern, "connection timeout") {
		t.Errorf("first group = %+v", first)
	}
	if g.Ungrouped != 1 || g.Assignment[len(lines)-1] != -1 {
		t.Errorf("long line not ungrouped: %d", g.Ungrouped)
	}
	if g.Assignment[0] != 1 || g.Assignment[1] != 0 {
		t.Errorf("assignment = %v", g.Assignment[:3])
	}
}

func TestFitLines(t *testing.T) {
	oneStream := []map[string]string{nil}
	lines := []api.LogLine{{Line: strings.Repeat("a", 100)}, {Line: strings.Repeat("b", 100)}, {Line: "c"}}
	kept, truncated := FitLines(lines, oneStream, 200)
	if len(kept) != 1 || !truncated {
		t.Errorf("kept %d, truncated %v", len(kept), truncated)
	}
	kept, truncated = FitLines(lines[:1], oneStream, 10)
	if len(kept) != 1 || truncated {
		t.Errorf("first line must always be kept")
	}
	escaped := []api.LogLine{{Line: strings.Repeat("&", 100)}, {Line: strings.Repeat("&", 100)}}
	if kept, truncated := FitLines(escaped, oneStream, 400); len(kept) != 1 || !truncated {
		t.Errorf("kept %d, truncated %v: & is six bytes once encoded", len(kept), truncated)
	}
}

func TestFitLinesCountsStreamsOnce(t *testing.T) {
	labels := map[string]string{"payload": strings.Repeat("x", 1000)}
	own := []api.LogLine{{Line: "a", Stream: 0}, {Line: "b", Stream: 1}, {Line: "c", Stream: 2}}
	if kept, truncated := FitLines(own, []map[string]string{labels, labels, labels}, 2500); len(kept) != 2 || !truncated {
		t.Errorf("a stream per line: kept %d, truncated %v, want 2 lines", len(kept), truncated)
	}
	shared := []api.LogLine{{Line: "a"}, {Line: "b"}, {Line: "c"}}
	if kept, truncated := FitLines(shared, []map[string]string{labels}, 2500); len(kept) != 3 || truncated {
		t.Errorf("one shared stream: kept %d, truncated %v, want 3 lines", len(kept), truncated)
	}
}

func TestFlatten(t *testing.T) {
	r, err := NewRedactor(nil)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 10, 16, 12, 0, 0, 0, time.UTC)
	streams := []telemetry.LogStream{
		{Labels: map[string]string{"app": "a"}, Entries: []telemetry.LogEntry{{Time: base, Line: "old"}}},
		{Labels: map[string]string{"app": "b", "db_password": "two words", "input_token": "12"}, Entries: []telemetry.LogEntry{
			{Time: base.Add(time.Second), Line: "password=hunter2"},
			{Time: base.Add(2 * time.Second), Line: strings.Repeat("x", maxLineLength+1)},
		}},
	}
	sample := Flatten(streams, r)
	wantStreams := []map[string]string{{"app": "a"}, {"app": "b", "db_password": redacted, "input_token": "12"}}
	if !reflect.DeepEqual(sample.Streams, wantStreams) {
		t.Fatalf("streams = %v, want %v", sample.Streams, wantStreams)
	}
	want := []api.LogLine{
		{Time: base.Add(2 * time.Second), Stream: 1, Line: strings.Repeat("x", maxLineLength) + "…"},
		{Time: base.Add(time.Second), Stream: 1, Line: "password=[REDACTED]"},
		{Time: base, Stream: 0, Line: "old"},
	}
	if !reflect.DeepEqual(sample.Lines, want) {
		t.Errorf("lines = %v, want %v", sample.Lines, want)
	}
}

func TestFitGroups(t *testing.T) {
	groups := []api.LogGroup{{Pattern: strings.Repeat(`"`, 100)}, {Pattern: "b"}}
	kept, truncated := FitGroups(groups, 250)
	if len(kept) != 1 || !truncated {
		t.Errorf("kept %d, truncated %v: escaped quotes must count twice", len(kept), truncated)
	}
	if kept, truncated := FitGroups(groups[:1], 10); len(kept) != 1 || truncated {
		t.Error("the first group must always be kept")
	}
}
