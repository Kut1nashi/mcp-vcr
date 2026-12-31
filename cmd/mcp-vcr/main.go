package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Kut1nashi/mcp-vcr/internal/audit"
	"github.com/Kut1nashi/mcp-vcr/internal/diff"
	"github.com/Kut1nashi/mcp-vcr/internal/record"
	"github.com/Kut1nashi/mcp-vcr/internal/replay"
)

var version = "0.1.1"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage()
		return 2
	}

	switch args[0] {
	case "record":
		return runRecord(args[1:])
	case "replay":
		return runReplay(args[1:])
	case "diff":
		return runDiff(args[1:])
	case "audit":
		return runAudit(args[1:])
	case "version", "-v", "--version":
		fmt.Fprintf(os.Stdout, "mcp-vcr v%s\n", version)
		return 0
	case "help", "-h", "--help":
		printUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "mcp-vcr: unknown subcommand %q\n\n", args[0])
		printUsage()
		return 2
	}
}

func printUsage() {
	fmt.Fprint(os.Stderr, `mcp-vcr - Zero-intrusion stdio record, replay, diff, and audit proxy for MCP

Usage:
  mcp-vcr record --tape session.jsonl [--redact] [--redact-paths] [--max-body 0] [--quiet] -- <server-cmd> [args...]
  mcp-vcr replay --tape session.jsonl [--strict] [--timeout 10s] [--out replay.jsonl] [--ignore-fields a,b] [--report-json] [--quiet] -- <server-cmd> [args...]
  mcp-vcr diff <old.jsonl> <new.jsonl> [--format text|json|markdown] [--fail-on-breaking]
  mcp-vcr audit <session.jsonl> [more.jsonl...] [--format text|json|markdown]
  mcp-vcr version
`)
}

// splitDashDash separates flags before "--" from the target server command after "--".
func splitDashDash(args []string) (flagArgs []string, cmdArgs []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

// hoistFlags moves recognized flags ahead of positional arguments so both
// "audit --format text a.jsonl" and "audit a.jsonl --format text" work cleanly.
func hoistFlags(args []string, valueFlags map[string]bool) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			pos = append(pos, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && valueFlags[name] && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
			continue
		}
		pos = append(pos, a)
	}
	return append(flags, pos...)
}

func runRecord(args []string) int {
	flagArgs, cmdArgs := splitDashDash(args)
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	tapePath := fs.String("tape", "", "Output JSONL tape file path (required)")
	redactFlag := fs.Bool("redact", false, "Redact secrets in the recorded tape (live traffic is never modified)")
	redactPaths := fs.Bool("redact-paths", false, "Also redact local user absolute paths in the recorded tape")
	maxBody := fs.Int("max-body", 0, "Truncate stored message payloads larger than this many bytes (0 = unlimited)")
	quiet := fs.Bool("quiet", false, "Suppress proxy diagnostic logs on stderr")

	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if *tapePath == "" {
		fmt.Fprintln(os.Stderr, "mcp-vcr record: --tape is required")
		return 2
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "mcp-vcr record: missing server command after '--'")
		return 2
	}

	_, err := record.Run(record.Options{
		TapePath:    *tapePath,
		Redact:      *redactFlag,
		RedactPaths: *redactPaths,
		MaxBody:     *maxBody,
		Quiet:       *quiet,
		Command:     cmdArgs,
		Stdin:       os.Stdin,
		Stdout:      os.Stdout,
		Stderr:      os.Stderr,
	})
	if err != nil {
		if !*quiet {
			fmt.Fprintf(os.Stderr, "mcp-vcr record: %v\n", err)
		}
		return 1
	}
	return 0
}

func runReplay(args []string) int {
	flagArgs, cmdArgs := splitDashDash(args)
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	tapePath := fs.String("tape", "", "Baseline JSONL tape file path (required)")
	outPath := fs.String("out", "", "Optional output path to record the replayed session")
	strict := fs.Bool("strict", false, "Fail on any content mismatch (not just schema/key/error regressions)")
	timeout := fs.Duration("timeout", 10*time.Second, "Per-request response timeout")
	ignoreFields := fs.String("ignore-fields", "", "Comma-separated JSON field names to ignore during comparison (e.g. ts,timestamp,requestId)")
	reportJSON := fs.Bool("report-json", false, "Print replay report as JSON")
	quiet := fs.Bool("quiet", false, "Suppress server stderr output")

	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(cmdArgs) == 0 {
		cmdArgs = fs.Args()
	}
	if *tapePath == "" {
		fmt.Fprintln(os.Stderr, "mcp-vcr replay: --tape is required")
		return 2
	}
	if len(cmdArgs) == 0 {
		fmt.Fprintln(os.Stderr, "mcp-vcr replay: missing server command after '--'")
		return 2
	}

	var ignores []string
	if *ignoreFields != "" {
		for _, part := range strings.Split(*ignoreFields, ",") {
			if p := strings.TrimSpace(part); p != "" {
				ignores = append(ignores, p)
			}
		}
	}

	rep, err := replay.Run(replay.Options{
		TapePath:     *tapePath,
		OutPath:      *outPath,
		Strict:       *strict,
		Timeout:      *timeout,
		IgnoreFields: ignores,
		ReportJSON:   *reportJSON,
		Quiet:        *quiet,
		Command:      cmdArgs,
		Stderr:       os.Stderr,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-vcr replay: %v\n", err)
		return 1
	}

	if *reportJSON {
		out, jerr := rep.FormatJSON()
		if jerr != nil {
			fmt.Fprintf(os.Stderr, "mcp-vcr replay: %v\n", jerr)
			return 1
		}
		fmt.Println(out)
	} else {
		fmt.Print(rep.FormatText())
	}

	if rep.HasRegression {
		return 1
	}
	return 0
}

func runDiff(args []string) int {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	format := fs.String("format", "text", "Output format: text, json, or markdown")
	failOnBreaking := fs.Bool("fail-on-breaking", false, "Exit with status 1 if any BREAKING change is detected")

	if err := fs.Parse(hoistFlags(args, map[string]bool{"format": true})); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) != 2 {
		fmt.Fprintln(os.Stderr, "mcp-vcr diff: expected <old.jsonl> <new.jsonl>")
		return 2
	}

	rep, err := diff.CompareFiles(pos[0], pos[1])
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-vcr diff: %v\n", err)
		return 1
	}

	out, err := rep.Format(*format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-vcr diff: %v\n", err)
		return 2
	}
	fmt.Println(out)

	if *failOnBreaking && rep.BreakingCount > 0 {
		return 1
	}
	return 0
}

func runAudit(args []string) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)

	format := fs.String("format", "text", "Output format: text, json, or markdown")

	if err := fs.Parse(hoistFlags(args, map[string]bool{"format": true})); err != nil {
		return 2
	}
	pos := fs.Args()
	if len(pos) == 0 {
		fmt.Fprintln(os.Stderr, "mcp-vcr audit: expected at least one <session.jsonl> file")
		return 2
	}

	rep, err := audit.AuditFiles(pos)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-vcr audit: %v\n", err)
		return 1
	}

	out, err := rep.Format(*format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "mcp-vcr audit: %v\n", err)
		return 2
	}
	fmt.Println(out)
	return 0
}
