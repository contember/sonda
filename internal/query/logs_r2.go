package query

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/connector/cloudflare"
	"github.com/contember/sonda/internal/policy"
	"github.com/contember/sonda/internal/telemetry"
)

const (
	// maxR2SearchObjects bounds the objects one search reads, newest first.
	maxR2SearchObjects = 50
	// maxR2SearchBytes bounds the bytes one search reads; past it, the total is a lower bound.
	maxR2SearchBytes = 64 << 20
)

// r2Logs reads logs stored as one R2 object per run under the binding's prefix. Keys are shown
// and taken relative to the prefix.
type r2Logs struct {
	scope  authz.R2LogScope
	client *cloudflare.Client
}

func newR2Logs(scope authz.R2LogScope, client *cloudflare.Client) logBackend {
	return &r2Logs{scope: scope, client: client}
}

func (b *r2Logs) dialect() api.Dialect { return api.DialectR2Object }

// r2Entry is a line of an object with its labels; seq orders lines of equal time by position.
type r2Entry struct {
	time   time.Time
	seq    int
	labels map[string]string
	line   string
}

// search reads the objects modified in the range, newest first, until it has limit matching
// lines, read maxR2SearchObjects objects or maxR2SearchBytes. The total counts the matches in
// the objects read, a lower bound when it stopped early or an object was cut.
func (b *r2Logs) search(ctx context.Context, r api.TimeRange, f policy.LogFilter, limit int) (logSearch, error) {
	filter, err := policy.R2Search(f)
	if err != nil {
		return logSearch{}, err
	}
	query := strings.TrimSpace("search r2://" + b.scope.Bucket() + "/" + b.scope.Prefix() + " " + filter.String())
	recordQuery(ctx, b.scope.Target, query)
	objects, err := b.objects(ctx, b.scope.Prefix(), r)
	if err != nil {
		return logSearch{}, err
	}
	result := logSearch{query: query, source: b.sourceRef(query)}
	var matched []r2Entry
	read := 0
	for i, object := range objects {
		if len(matched) >= limit || i == maxR2SearchObjects || read >= maxR2SearchBytes {
			result.totalLowerBound = true
			break
		}
		data, cut, err := b.client.R2Read(ctx, b.scope, object)
		if err != nil {
			return logSearch{}, err
		}
		read += len(data)
		if cut {
			result.totalLowerBound, result.truncated = true, true
		}
		for _, e := range b.entries(object, data, cut) {
			if e.time.Before(r.From) || e.time.After(r.To) || !filter.Match(e.labels, e.line) {
				continue
			}
			result.total++
			matched = append(matched, e)
		}
	}
	result.streams, _ = newestStreams(matched, limit)
	return result, nil
}

// query reads one object ({"key": …}) regardless of the range, or lists the objects of a
// sub-prefix ({"prefix": …}) modified in the range; both newest first, at most limit lines.
// Objects return lines only, so step is not used.
func (b *r2Logs) query(ctx context.Context, r api.TimeRange, text string, limit int, _ string) (logQuery, error) {
	q, err := policy.ParseR2Query(b.scope, text)
	if err != nil {
		return logQuery{}, err
	}
	recordQuery(ctx, b.scope.Target, q.String())
	result := logQuery{query: q.String(), source: b.sourceRef(q.String())}
	if q.List() {
		objects, err := b.objects(ctx, q.Prefix(), r)
		if err != nil {
			return logQuery{}, err
		}
		if len(objects) > limit {
			objects, result.truncated = objects[:limit], true
		}
		entries := make([]telemetry.LogEntry, len(objects))
		for i, o := range objects {
			line, err := json.Marshal(struct {
				Key          string    `json:"key"`
				Size         int64     `json:"size"`
				LastModified time.Time `json:"lastModified"`
			}{b.relative(o.Key), o.Size, o.LastModified})
			if err != nil {
				return logQuery{}, err
			}
			entries[i] = telemetry.LogEntry{Time: o.LastModified, Line: string(line)}
		}
		result.streams = []telemetry.LogStream{{Labels: map[string]string{"prefix": b.relative(q.Prefix())}, Entries: entries}}
		return result, nil
	}
	object, err := b.client.R2Stat(ctx, b.scope, q.Key())
	if err != nil {
		return logQuery{}, err
	}
	data, cut, err := b.client.R2Read(ctx, b.scope, object)
	if err != nil {
		return logQuery{}, err
	}
	var dropped bool
	result.streams, dropped = newestStreams(b.entries(object, data, cut), limit)
	result.truncated = cut || dropped
	return result, nil
}

func (b *r2Logs) fields(context.Context, api.TimeRange) (api.LogFields, error) {
	result := api.LogFields{Labels: []api.LogLabel{}, Fields: make([]api.LogField, len(policy.R2Fields))}
	for i, name := range policy.R2Fields {
		result.Fields[i] = api.LogField{Name: name}
	}
	return result, nil
}

// objects lists the objects under prefix modified in the range, newest first.
func (b *r2Logs) objects(ctx context.Context, prefix string, r api.TimeRange) ([]cloudflare.R2Object, error) {
	all, err := b.client.R2Objects(ctx, b.scope, prefix)
	if err != nil {
		return nil, err
	}
	objects := slices.DeleteFunc(all, func(o cloudflare.R2Object) bool {
		return o.LastModified.Before(r.From) || o.LastModified.After(r.To)
	})
	slices.SortFunc(objects, func(a, b cloudflare.R2Object) int {
		return cmp.Or(b.LastModified.Compare(a.LastModified), strings.Compare(a.Key, b.Key))
	})
	return objects, nil
}

// r2Line is an NDJSON line of a run's output.
type r2Line struct {
	TS     *float64 `json:"ts"` // epoch ms
	Stream *string  `json:"stream"`
	Text   *string  `json:"text"`
}

// entries splits an object into lines. A JSON object with a numeric ts and a string text is a
// line at that time with its stream as a label; any other line is text at the object's
// modification time. A cut object is labelled with what was read.
func (b *r2Logs) entries(object cloudflare.R2Object, data []byte, cut bool) []r2Entry {
	key := b.relative(object.Key)
	plain := map[string]string{"key": key}
	if cut {
		plain["cut"] = fmt.Sprintf("read the last %d MiB", cloudflare.MaxR2ObjectBytes>>20)
	}
	streams := map[string]map[string]string{}
	var entries []r2Entry
	for seq, raw := range bytes.Split(data, []byte("\n")) {
		raw = bytes.TrimRight(raw, "\r")
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var parsed r2Line
		if raw[0] == '{' && json.Unmarshal(raw, &parsed) == nil && parsed.TS != nil && parsed.Text != nil {
			labels := plain
			if parsed.Stream != nil {
				if labels = streams[*parsed.Stream]; labels == nil {
					labels = map[string]string{"key": key, "stream": *parsed.Stream}
					if cut {
						labels["cut"] = plain["cut"]
					}
					streams[*parsed.Stream] = labels
				}
			}
			entries = append(entries, r2Entry{time: time.UnixMilli(int64(*parsed.TS)).UTC(), seq: seq, labels: labels, line: *parsed.Text})
			continue
		}
		entries = append(entries, r2Entry{time: object.LastModified, seq: seq, labels: plain, line: string(raw)})
	}
	return entries
}

// newestStreams keeps the newest limit entries, the later line first at equal times, as one
// stream per label set; dropped reports that some were left out.
func newestStreams(entries []r2Entry, limit int) ([]telemetry.LogStream, bool) {
	slices.SortStableFunc(entries, func(a, b r2Entry) int {
		return cmp.Or(b.time.Compare(a.time), cmp.Compare(b.seq, a.seq))
	})
	dropped := len(entries) > limit
	if dropped {
		entries = entries[:limit]
	}
	var streams []telemetry.LogStream
	byLabels := map[string]int{}
	for _, e := range entries {
		id := labelsID(e.labels)
		i, ok := byLabels[id]
		if !ok {
			i = len(streams)
			byLabels[id] = i
			streams = append(streams, telemetry.LogStream{Labels: e.labels})
		}
		streams[i].Entries = append(streams[i].Entries, telemetry.LogEntry{Time: e.time, Line: e.line})
	}
	return streams, dropped
}

func labelsID(labels map[string]string) string {
	encoded, _ := json.Marshal(labels)
	return string(encoded)
}

func (b *r2Logs) relative(key string) string {
	return strings.TrimPrefix(key, b.scope.Prefix())
}

// sourceRef has no URL: the query names the bucket and the keys read.
func (b *r2Logs) sourceRef(query string) api.SourceRef {
	return api.SourceRef{Kind: string(b.scope.Source().Type), Query: query}
}
