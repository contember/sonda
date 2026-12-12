package betterstack

import (
	"encoding/json"
	"time"
)

// rowTimeLayouts are the forms a row's dt may take: ISO 8601, or ClickHouse's DateTime64 in UTC.
var rowTimeLayouts = []string{time.RFC3339Nano, "2006-01-02 15:04:05.999999999", "2006-01-02T15:04:05.999999999"}

type row struct {
	DT  string          `json:"dt"`
	Raw json.RawMessage `json:"raw"`
}

// rawEvent is the part of a Sentry protocol event Sonda reads.
type rawEvent struct {
	EventID     string          `json:"event_id"`
	Level       string          `json:"level"`
	Environment string          `json:"environment"`
	Release     string          `json:"release"`
	ServerName  string          `json:"server_name"`
	Message     json.RawMessage `json:"message"`
	LogEntry    *logEntry       `json:"logentry"`
	Tags        json.RawMessage `json:"tags"`
	Exception   json.RawMessage `json:"exception"`
	Contexts    struct {
		Trace struct {
			TraceID string `json:"trace_id"`
		} `json:"trace"`
	} `json:"contexts"`
}

type logEntry struct {
	Formatted string `json:"formatted"`
	Message   string `json:"message"`
}

type rawException struct {
	Type       string `json:"type"`
	Value      string `json:"value"`
	Module     string `json:"module"`
	Stacktrace *struct {
		Frames []rawFrame `json:"frames"`
	} `json:"stacktrace"`
}

type rawFrame struct {
	Function string `json:"function"`
	Filename string `json:"filename"`
	AbsPath  string `json:"abs_path"`
	Module   string `json:"module"`
	LineNo   int    `json:"lineno"`
	ColNo    int    `json:"colno"`
	InApp    bool   `json:"in_app"`
}

// parseRow reads one row of the events query. A row that does not hold a readable event is
// skipped, so one malformed event does not hide the others.
func parseRow(data json.RawMessage) (Event, bool) {
	var r row
	if json.Unmarshal(data, &r) != nil {
		return Event{}, false
	}
	at, ok := rowTime(r.DT)
	if !ok {
		return Event{}, false
	}
	payload := []byte(r.Raw)
	// raw is the event object, or the event's JSON text in a string.
	var text string
	if json.Unmarshal(r.Raw, &text) == nil {
		payload = []byte(text)
	}
	var raw rawEvent
	if json.Unmarshal(payload, &raw) != nil {
		return Event{}, false
	}
	exceptions, ok := parseExceptions(raw.Exception)
	if !ok {
		return Event{}, false
	}
	return Event{
		ID:          raw.EventID,
		Time:        at,
		Level:       raw.Level,
		Environment: raw.Environment,
		Release:     raw.Release,
		ServerName:  raw.ServerName,
		Message:     message(raw),
		TraceID:     raw.Contexts.Trace.TraceID,
		Tags:        parseTags(raw.Tags),
		Exceptions:  exceptions,
	}, true
}

func rowTime(s string) (time.Time, bool) {
	for _, layout := range rowTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// message reads the message as a string or as a log entry object, the two protocol forms.
func message(raw rawEvent) string {
	var text string
	if json.Unmarshal(raw.Message, &text) == nil && text != "" {
		return text
	}
	var entry logEntry
	if json.Unmarshal(raw.Message, &entry) == nil {
		if entry.Formatted != "" {
			return entry.Formatted
		}
		if entry.Message != "" {
			return entry.Message
		}
	}
	if raw.LogEntry != nil {
		if raw.LogEntry.Formatted != "" {
			return raw.LogEntry.Formatted
		}
		return raw.LogEntry.Message
	}
	return ""
}

// parseTags reads tags as an object or as a list of [key, value] pairs; values that are not
// strings are left out.
func parseTags(data json.RawMessage) map[string]string {
	tags := map[string]string{}
	var object map[string]json.RawMessage
	if json.Unmarshal(data, &object) == nil {
		for key, value := range object {
			var s string
			if json.Unmarshal(value, &s) == nil {
				tags[key] = s
			}
		}
		return tags
	}
	var pairs [][]json.RawMessage
	if json.Unmarshal(data, &pairs) == nil {
		for _, pair := range pairs {
			var key, value string
			if len(pair) == 2 && json.Unmarshal(pair[0], &key) == nil && json.Unmarshal(pair[1], &value) == nil {
				tags[key] = value
			}
		}
	}
	return tags
}

// parseExceptions reads exception as {values: [...]} or as a bare list; none is fine, a
// malformed one is not.
func parseExceptions(data json.RawMessage) ([]Exception, bool) {
	if len(data) == 0 || string(data) == "null" {
		return nil, true
	}
	var values []rawException
	var wrapped struct {
		Values []rawException `json:"values"`
	}
	if json.Unmarshal(data, &wrapped) == nil {
		values = wrapped.Values
	} else if json.Unmarshal(data, &values) != nil {
		return nil, false
	}
	exceptions := make([]Exception, 0, len(values))
	for _, v := range values {
		exception := Exception{Type: v.Type, Value: v.Value, Module: v.Module}
		if v.Stacktrace != nil {
			for _, f := range v.Stacktrace.Frames {
				exception.Frames = append(exception.Frames, Frame(f))
			}
		}
		exceptions = append(exceptions, exception)
	}
	return exceptions, true
}
