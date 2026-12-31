package audit

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"

	"github.com/Kut1nashi/mcp-vcr/internal/protocol"
	"github.com/Kut1nashi/mcp-vcr/internal/redact"
	"github.com/Kut1nashi/mcp-vcr/internal/tape"
)

// MethodStats aggregates latency, error rate, byte volume, and estimated tokens for one method or tool.
type MethodStats struct {
	Key             string  `json:"key"`
	Calls           int     `json:"calls"`
	Errors          int     `json:"errors"`
	ErrorRate       float64 `json:"error_rate"`
	P50LatencyMS    float64 `json:"p50_latency_ms"`
	P95LatencyMS    float64 `json:"p95_latency_ms"`
	MaxLatencyMS    float64 `json:"max_latency_ms"`
	RequestBytes    int     `json:"request_bytes"`
	ResponseBytes   int     `json:"response_bytes"`
	TotalBytes      int     `json:"total_bytes"`
	EstimatedTokens int     `json:"estimated_tokens"`
}

// SecretAlert reports an unredacted sensitive pattern detected in a tape file.
type SecretAlert struct {
	File   string `json:"file"`
	Seq    int64  `json:"seq"`
	Dir    string `json:"dir"`
	Rule   string `json:"rule"`
	Tag    string `json:"tag"`
	Count  int    `json:"count"`
	Sample string `json:"sample,omitempty"`
}

// Report contains the complete health, performance, token, and security audit summary.
type Report struct {
	Files              []string      `json:"files"`
	TotalFrames        int           `json:"total_frames"`
	TotalRequests      int           `json:"total_requests"`
	TotalResponses     int           `json:"total_responses"`
	TotalNotifications int           `json:"total_notifications"`
	TotalErrors        int           `json:"total_errors"`
	TotalBytes         int           `json:"total_bytes"`
	EstimatedTokens    int           `json:"estimated_tokens"`
	TokenHeuristicNote string        `json:"token_heuristic_note"`
	Methods            []MethodStats `json:"methods"`
	SecretAlerts       []SecretAlert `json:"secret_alerts"`
}

// AuditFiles reads one or more JSONL tape files and produces an audit Report.
func AuditFiles(paths []string) (*Report, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("at least one tape file is required")
	}
	rep := &Report{
		Files:              append([]string(nil), paths...),
		TokenHeuristicNote: "Estimated heuristically at ~4 chars/token (bytes / 4); not an exact model tokenizer count.",
	}

	type bucket struct {
		calls     int
		errors    int
		latencies []float64
		reqBytes  int
		respBytes int
	}
	buckets := make(map[string]*bucket)
	getBucket := func(key string) *bucket {
		b, ok := buckets[key]
		if !ok {
			b = &bucket{}
			buckets[key] = b
		}
		return b
	}

	scanner := redact.NewEngine(true)

	for _, path := range paths {
		records, err := tape.ReadAll(path)
		if err != nil {
			return nil, err
		}

		reqKey := make(map[string]string)

		for _, rec := range records {
			rep.TotalFrames++
			rep.TotalBytes += rec.Bytes

			meta := protocol.ParseMeta(rec.Message)
			method := rec.Method
			if method == "" {
				method = meta.Method
			}
			tool := rec.Tool
			if tool == "" {
				tool = meta.Tool
			}

			if rec.Dir == tape.DirClientToServer {
				if meta.IsNotification {
					rep.TotalNotifications++
				} else {
					rep.TotalRequests++
				}
				key := method
				if tool != "" {
					key = "tools/call:" + tool
				}
				if key != "" {
					if meta.HasID {
						reqKey[meta.IDKey] = key
					}
					b := getBucket(key)
					b.reqBytes += rec.Bytes
					if meta.IsNotification {
						b.calls++
					}
				}
			} else if rec.Dir == tape.DirServerToClient {
				if meta.IsNotification {
					rep.TotalNotifications++
				} else {
					rep.TotalResponses++
				}
				key := method
				if tool != "" {
					key = "tools/call:" + tool
				}
				if key == "" && meta.HasID {
					key = reqKey[meta.IDKey]
				}
				isErr := rec.IsError || meta.HasError
				if isErr {
					rep.TotalErrors++
				}
				if key != "" {
					b := getBucket(key)
					b.calls++
					b.respBytes += rec.Bytes
					if isErr {
						b.errors++
					}
					if rec.LatencyMS != nil {
						b.latencies = append(b.latencies, *rec.LatencyMS)
					}
				}
			}

			// Scan for unredacted secrets or local paths.
			for _, f := range scanner.ScanJSON(rec.Message) {
				rep.SecretAlerts = append(rep.SecretAlerts, SecretAlert{
					File:   path,
					Seq:    rec.Seq,
					Dir:    rec.Dir,
					Rule:   f.Rule,
					Tag:    f.Tag,
					Count:  f.Count,
					Sample: f.Sample,
				})
			}
		}
	}

	rep.EstimatedTokens = estimateTokens(rep.TotalBytes)

	keys := make([]string, 0, len(buckets))
	for k := range buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		b := buckets[k]
		totalB := b.reqBytes + b.respBytes
		var errRate float64
		if b.calls > 0 {
			errRate = float64(b.errors) / float64(b.calls)
		}
		sort.Float64s(b.latencies)
		rep.Methods = append(rep.Methods, MethodStats{
			Key:             k,
			Calls:           b.calls,
			Errors:          b.errors,
			ErrorRate:       round2(errRate),
			P50LatencyMS:    round2(percentile(b.latencies, 50)),
			P95LatencyMS:    round2(percentile(b.latencies, 95)),
			MaxLatencyMS:    round2(maxVal(b.latencies)),
			RequestBytes:    b.reqBytes,
			ResponseBytes:   b.respBytes,
			TotalBytes:      totalB,
			EstimatedTokens: estimateTokens(totalB),
		})
	}

	return rep, nil
}

// Format renders the audit report as "text", "json", or "markdown".
func (r *Report) Format(format string) (string, error) {
	switch strings.ToLower(format) {
	case "json":
		b, err := json.MarshalIndent(r, "", "  ")
		return string(b), err
	case "markdown", "md":
		return r.formatMarkdown(), nil
	case "", "text":
		return r.formatText(), nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected text, json, or markdown)", format)
	}
}

func (r *Report) formatText() string {
	var b strings.Builder
	fmt.Fprintf(&b, "mcp-vcr audit (%d file(s))\n", len(r.Files))
	fmt.Fprintf(&b, "Frames: %d (req=%d, resp=%d, notif=%d, errors=%d)\n",
		r.TotalFrames, r.TotalRequests, r.TotalResponses, r.TotalNotifications, r.TotalErrors)
	fmt.Fprintf(&b, "Bytes: %d | Estimated tokens: ~%d (%s)\n",
		r.TotalBytes, r.EstimatedTokens, r.TokenHeuristicNote)

	if len(r.Methods) > 0 {
		b.WriteString("\n[Methods & Tools]\n")
		for _, m := range r.Methods {
			fmt.Fprintf(&b, "  - %-28s calls=%d err=%.0f%% p50=%.2fms p95=%.2fms max=%.2fms bytes=%d (~%d tok)\n",
				m.Key, m.Calls, m.ErrorRate*100, m.P50LatencyMS, m.P95LatencyMS, m.MaxLatencyMS, m.TotalBytes, m.EstimatedTokens)
		}
	}

	if len(r.SecretAlerts) > 0 {
		fmt.Fprintf(&b, "\n[Secret Scan Alerts: %d]\n", len(r.SecretAlerts))
		for _, a := range r.SecretAlerts {
			fmt.Fprintf(&b, "  - %s seq=%d (%s) rule=%s count=%d sample=%s\n",
				a.File, a.Seq, a.Dir, a.Rule, a.Count, a.Sample)
		}
	} else {
		b.WriteString("\n[Secret Scan Alerts: 0] Clean.\n")
	}

	return b.String()
}

func (r *Report) formatMarkdown() string {
	var b strings.Builder
	b.WriteString("# mcp-vcr Audit Report\n\n")
	fmt.Fprintf(&b, "- **Files:** %d\n", len(r.Files))
	fmt.Fprintf(&b, "- **Frames:** %d (requests: %d, responses: %d, notifications: %d, errors: %d)\n",
		r.TotalFrames, r.TotalRequests, r.TotalResponses, r.TotalNotifications, r.TotalErrors)
	fmt.Fprintf(&b, "- **Total Bytes:** %d | **Estimated Tokens:** ~%d\n", r.TotalBytes, r.EstimatedTokens)
	fmt.Fprintf(&b, "- *Note:* %s\n\n", r.TokenHeuristicNote)

	if len(r.Methods) > 0 {
		b.WriteString("## Methods & Tools\n\n")
		b.WriteString("| Key | Calls | Error Rate | P50 (ms) | P95 (ms) | Max (ms) | Bytes | Est. Tokens |\n")
		b.WriteString("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n")
		for _, m := range r.Methods {
			fmt.Fprintf(&b, "| `%s` | %d | %.0f%% | %.2f | %.2f | %.2f | %d | ~%d |\n",
				m.Key, m.Calls, m.ErrorRate*100, m.P50LatencyMS, m.P95LatencyMS, m.MaxLatencyMS, m.TotalBytes, m.EstimatedTokens)
		}
		b.WriteByte('\n')
	}

	if len(r.SecretAlerts) > 0 {
		fmt.Fprintf(&b, "## Secret Scan Alerts (%d)\n\n", len(r.SecretAlerts))
		b.WriteString("| File | Seq | Dir | Rule | Count | Sample |\n")
		b.WriteString("| --- | ---: | --- | --- | ---: | --- |\n")
		for _, a := range r.SecretAlerts {
			fmt.Fprintf(&b, "| `%s` | %d | %s | `%s` | %d | `%s` |\n",
				escapeMDCell(a.File), a.Seq, a.Dir, a.Rule, a.Count, escapeMDCell(a.Sample))
		}
	} else {
		b.WriteString("## Secret Scan Alerts\n\nNone detected.\n")
	}

	return b.String()
}

func escapeMDCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "|", `\|`)
	return s
}

func estimateTokens(byteCount int) int {
	if byteCount <= 0 {
		return 0
	}
	return int(math.Ceil(float64(byteCount) / 4.0))
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	rank := (p / 100.0) * float64(len(sorted)-1)
	lo := int(math.Floor(rank))
	hi := int(math.Ceil(rank))
	if lo == hi {
		return sorted[lo]
	}
	frac := rank - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

func maxVal(sorted []float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[len(sorted)-1]
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
