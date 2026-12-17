package aws

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/dustin/go-humanize"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/telemetry"
)

// s3API is the part of the S3 client the connector uses.
type s3API interface {
	ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, opts ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
	GetObject(ctx context.Context, in *s3.GetObjectInput, opts ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	GetBucketVersioning(ctx context.Context, in *s3.GetBucketVersioningInput, opts ...func(*s3.Options)) (*s3.GetBucketVersioningOutput, error)
	GetBucketLifecycleConfiguration(ctx context.Context, in *s3.GetBucketLifecycleConfigurationInput, opts ...func(*s3.Options)) (*s3.GetBucketLifecycleConfigurationOutput, error)
}

const (
	// MaxALBRange bounds the window of one access log read.
	MaxALBRange = 6 * time.Hour
	// MaxALBScanBytes bounds the compressed log files one read downloads.
	MaxALBScanBytes = 256 << 20
	// albInterval is how often a load balancer node writes a log file.
	albInterval = 5 * time.Minute
	// albSlack covers entries filed just after the end of their interval.
	albSlack = time.Minute
	// albReaders is how many log files are downloaded and parsed at once; a read waits on the
	// network far more than on parsing.
	albReaders = 8
	// maxALBLine bounds one log line; a longer one fails the read instead of being cut.
	maxALBLine = 1 << 20
)

type albFile struct {
	key  string
	size int64
}

// ALBRequests reads the access log entries of the scope's load balancer whose time is in r. keep
// is called concurrently for each entry and must not keep it; visit is called, one entry at a
// time, for each entry keep accepts. An error from visit stops the read and is returned.
func (c *Client) ALBRequests(ctx context.Context, scope authz.ALBLogScope, r api.TimeRange, keep func(*telemetry.ALBRequest) bool, visit func(*telemetry.ALBRequest) error) error {
	if r.To.Sub(r.From) > MaxALBRange {
		return apierr.New(api.CodeLimitExceeded, "access logs are read for at most %s at once; narrow the range", MaxALBRange)
	}
	logs := scope.Logs()
	files, err := c.albFiles(ctx, logs, r)
	if err != nil {
		return err
	}
	var size int64
	for _, f := range files {
		size += f.size
	}
	if size > MaxALBScanBytes {
		return apierr.New(api.CodeLimitExceeded, "the range has %s of access logs in %d files, the limit is %s; narrow the range",
			humanize.IBytes(uint64(size)), len(files), humanize.IBytes(MaxALBScanBytes))
	}
	var read atomic.Int64
	err = c.readALBFiles(ctx, logs.Bucket, files, r, keep, visit, &read)
	if errors.Is(err, context.DeadlineExceeded) {
		return apierr.New(api.CodeTimeout, "the query timed out after reading %d of %d access log files (%s); narrow the range",
			read.Load(), len(files), humanize.IBytes(uint64(size)))
	}
	return err
}

func (c *Client) readALBFiles(ctx context.Context, bucket string, files []albFile, r api.TimeRange, keep func(*telemetry.ALBRequest) bool, visit func(*telemetry.ALBRequest) error, read *atomic.Int64) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	work := make(chan albFile)
	entries := make(chan *telemetry.ALBRequest, 256)
	var readers sync.WaitGroup
	for range min(albReaders, len(files)) {
		readers.Go(func() {
			for f := range work {
				if err := c.readALBFile(ctx, bucket, f.key, r, keep, entries); err != nil {
					cancel(err)
					return
				}
				read.Add(1)
			}
		})
	}
	go func() {
		defer close(work)
		for _, f := range files {
			select {
			case work <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		readers.Wait()
		close(entries)
	}()
	for entry := range entries {
		if ctx.Err() != nil {
			continue // drain, so the readers can finish
		}
		if err := visit(entry); err != nil {
			cancel(err)
		}
	}
	return context.Cause(ctx)
}

// albFiles lists the log files of the load balancer whose interval overlaps r. A file is named
// by the end of its interval and holds the entries whose time is in it; a few written just after
// the end land in it too, so files that end shortly before r are read as well.
func (c *Client) albFiles(ctx context.Context, logs config.ALBLogs, r api.TimeRange) ([]albFile, error) {
	from, to := r.From.UTC().Add(-albSlack), r.To.UTC().Add(albInterval)
	var files []albFile
	first := from.Truncate(24 * time.Hour)
	for day := first; !day.After(to); day = day.Add(24 * time.Hour) {
		prefix := albDayPrefix(logs, day) + albFilePrefix(logs)
		input := &s3.ListObjectsV2Input{Bucket: sdkaws.String(logs.Bucket), Prefix: sdkaws.String(prefix)}
		if day.Equal(first) {
			// Keys sort by the end of their interval; skip those that end before the range.
			input.StartAfter = sdkaws.String(prefix + from.Format("20060102T1504Z"))
		}
		for {
			out, err := c.s3.ListObjectsV2(ctx, input)
			if err != nil {
				return nil, c.apiError("ListObjectsV2", err)
			}
			done := !sdkaws.ToBool(out.IsTruncated)
			for _, object := range out.Contents {
				key := sdkaws.ToString(object.Key)
				end, ok := albFileEnd(strings.TrimPrefix(key, prefix))
				if !ok {
					continue
				}
				if end.After(to) {
					done = true
					break
				}
				if end.After(from) {
					files = append(files, albFile{key: key, size: sdkaws.ToInt64(object.Size)})
				}
			}
			if done {
				break
			}
			input.ContinuationToken = out.NextContinuationToken
			input.StartAfter = nil
		}
	}
	return files, nil
}

func albDayPrefix(logs config.ALBLogs, day time.Time) string {
	prefix := ""
	if logs.Prefix != "" {
		prefix = logs.Prefix + "/"
	}
	return prefix + "AWSLogs/" + logs.Account + "/elasticloadbalancing/" + logs.Region + "/" + day.Format("2006/01/02") + "/"
}

func albFilePrefix(logs config.ALBLogs) string {
	return logs.Account + "_elasticloadbalancing_" + logs.Region + "_" + logs.FileID + "_"
}

// albFileEnd reads the end of the interval from the rest of a file name: 20261205T2005Z_<ip>_<random>.log.gz.
func albFileEnd(rest string) (time.Time, bool) {
	stamp, _, ok := strings.Cut(rest, "_")
	if !ok {
		return time.Time{}, false
	}
	end, err := time.Parse("20060102T1504Z", stamp)
	return end, err == nil
}

func (c *Client) readALBFile(ctx context.Context, bucket, key string, r api.TimeRange, keep func(*telemetry.ALBRequest) bool, entries chan<- *telemetry.ALBRequest) error {
	out, err := c.s3.GetObject(ctx, &s3.GetObjectInput{Bucket: sdkaws.String(bucket), Key: sdkaws.String(key)})
	if err != nil {
		return c.apiError("GetObject", err)
	}
	defer out.Body.Close()
	unzipped, err := gzip.NewReader(out.Body)
	if err != nil {
		return c.albReadError(key, err)
	}
	scanner := bufio.NewScanner(unzipped)
	scanner.Buffer(make([]byte, 64*1024), maxALBLine)
	for lines := 0; scanner.Scan(); lines++ {
		// Lines the filter drops never reach the send below, which also watches ctx.
		if lines%1024 == 0 && ctx.Err() != nil {
			return context.Cause(ctx)
		}
		entry, err := ParseALBLine(scanner.Text())
		if err != nil {
			return apierr.Upstream("source %s: access log %s: %v", c.source.Name, key, err)
		}
		if entry.Time.Before(r.From) || entry.Time.After(r.To) || !keep(&entry) {
			continue
		}
		select {
		case entries <- &entry:
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
	if err := scanner.Err(); err != nil {
		return c.albReadError(key, err)
	}
	return nil
}

func (c *Client) albReadError(key string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return apierr.Upstream("source %s: reading access log %s: %v", c.source.Name, key, err)
}

// ParseALBLine parses one access log entry. Fields are space separated; some are quoted.
// Errors name the field, never its value, which may hold a query string.
func ParseALBLine(line string) (telemetry.ALBRequest, error) {
	fields, err := splitALBLine(line)
	if err != nil {
		return telemetry.ALBRequest{}, err
	}
	const (
		fType = iota
		fTime
		_ // elb
		fClient
		fTarget
		fRequestTime
		fTargetTime
		fResponseTime
		fELBStatus
		fTargetStatus
		fReceived
		fSent
		fRequest
		fCreated = 21
	)
	if len(fields) <= fCreated {
		return telemetry.ALBRequest{}, fmt.Errorf("entry has %d fields, expected at least %d", len(fields), fCreated+1)
	}
	entry := telemetry.ALBRequest{Type: fields[fType], Client: fields[fClient], Target: fields[fTarget]}
	if entry.Time, err = time.Parse(time.RFC3339Nano, fields[fTime]); err != nil {
		return entry, errors.New("time is not a timestamp")
	}
	if fields[fCreated] != "-" {
		if entry.Created, err = time.Parse(time.RFC3339Nano, fields[fCreated]); err != nil {
			return entry, errors.New("request_creation_time is not a timestamp")
		}
	}
	for _, d := range []struct {
		name, field string
		target      *time.Duration
	}{
		{"request_processing_time", fields[fRequestTime], &entry.RequestTime},
		{"target_processing_time", fields[fTargetTime], &entry.TargetTime},
		{"response_processing_time", fields[fResponseTime], &entry.ResponseTime},
	} {
		seconds, err := strconv.ParseFloat(d.field, 64)
		if err != nil {
			return entry, fmt.Errorf("%s is not a number", d.name)
		}
		*d.target = time.Duration(seconds * float64(time.Second))
		if seconds < 0 {
			*d.target = -1
		}
	}
	if entry.ELBStatus, err = albInt(fields[fELBStatus]); err != nil {
		return entry, errors.New("elb_status_code is not a number")
	}
	if entry.TargetStatus, err = albInt(fields[fTargetStatus]); err != nil {
		return entry, errors.New("target_status_code is not a number")
	}
	received, err := albInt(fields[fReceived])
	if err != nil {
		return entry, errors.New("received_bytes is not a number")
	}
	sent, err := albInt(fields[fSent])
	if err != nil {
		return entry, errors.New("sent_bytes is not a number")
	}
	entry.Received, entry.Sent = int64(received), int64(sent)
	entry.Method, entry.Host, entry.Path = splitALBRequest(fields[fRequest])
	return entry, nil
}

// albInt reads a number or "-" (none) as 0.
func albInt(field string) (int, error) {
	if field == "-" {
		return 0, nil
	}
	return strconv.Atoi(field)
}

// splitALBRequest splits "GET https://host:443/path?query HTTP/1.1" into the method, the host
// without its port and the path without the query string. A request the load balancer could
// not parse is logged as "- http://host:80- -"; its parts are empty.
func splitALBRequest(request string) (method, host, path string) {
	method, rest, _ := strings.Cut(request, " ")
	rawURL, _, _ := strings.Cut(rest, " ")
	// Cut first, so no part of the query string reaches the host or the path.
	rawURL, _, _ = strings.Cut(rawURL, "?")
	rawURL, _, _ = strings.Cut(rawURL, "#")
	_, afterScheme, ok := strings.Cut(rawURL, "://")
	if !ok {
		return method, "", ""
	}
	authority, path, _ := strings.Cut(afterScheme, "/")
	path = "/" + path
	host = authority
	if i := strings.LastIndexByte(authority, ':'); i >= 0 && !strings.HasSuffix(authority, "]") {
		host = authority[:i]
	}
	return method, strings.Trim(host, "[]"), path
}

// splitALBLine splits on spaces; a field in double quotes may contain spaces and escaped quotes.
func splitALBLine(line string) ([]string, error) {
	fields := make([]string, 0, 36)
	for i := 0; i < len(line); {
		switch {
		case line[i] == ' ':
			i++
		case line[i] == '"':
			escaped := false
			j := i + 1
			for ; j < len(line) && line[j] != '"'; j++ {
				if line[j] == '\\' && j+1 < len(line) {
					escaped = true
					j++
				}
			}
			if j >= len(line) {
				return nil, errors.New("unterminated quoted field")
			}
			field := line[i+1 : j]
			if escaped {
				field = unescapeALB(field)
			}
			fields = append(fields, field)
			i = j + 1
		default:
			j := strings.IndexByte(line[i:], ' ')
			if j < 0 {
				j = len(line) - i
			}
			fields = append(fields, line[i:i+j])
			i += j
		}
	}
	return fields, nil
}

func unescapeALB(field string) string {
	var b strings.Builder
	for i := 0; i < len(field); i++ {
		if field[i] == '\\' && i+1 < len(field) {
			i++
		}
		b.WriteByte(field[i])
	}
	return b.String()
}
