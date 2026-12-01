package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"github.com/oasm-platform/oasm-connectors/sdk/gitrepo"
)

// semgrepConfig is the tool profile (configSchema in manifest.yaml).
type semgrepConfig struct {
	// Rules are semgrep --config values: registry packs (p/default,
	// p/owasp-top-ten, p/golang, ...) or rule ids. Fetched from the Semgrep
	// registry at scan time.
	Rules []string `json:"rules"`
	// Exclude are path globs skipped by the scan (in addition to
	// semgrep's own .semgrepignore defaults).
	Exclude []string `json:"exclude"`
	// MinSeverity drops findings below this platform severity.
	MinSeverity string `json:"minSeverity"`
	// Jobs is the number of semgrep worker processes.
	Jobs int `json:"jobs"`
	// MaxTargetBytes skips files larger than this (minified bundles,
	// generated code).
	MaxTargetBytes int `json:"maxTargetBytes"`
	// TimeoutSeconds bounds one rule on one file.
	TimeoutSeconds int `json:"timeoutSeconds"`
}

var (
	defaultRules = []string{"p/default"}
	// Never worth scanning: vendored and generated trees blow up scan time
	// and produce findings nobody owns.
	defaultExclude = []string{
		"node_modules", "vendor", "Pods", "bower_components",
		"dist", "build", "*.min.js", "*.bundle.js",
	}
)

const (
	defaultJobs           = 1
	maxJobs               = 8
	defaultMaxTargetBytes = 1_000_000
	defaultTimeoutSeconds = 10
	maxTimeoutSeconds     = 300
)

// SemgrepAdapter runs Semgrep (static analysis) on one repository.
//
// Inputs follow the SDK repository contract (sdk/gitrepo): the platform sends
// `repository` (https clone URL), `ref`, and `username`/`token` for private
// repositories. The repository is shallow-cloned, scanned, and removed.
//
// The checkout goes under SEMGREP_WORKDIR (a persisted volume in the image)
// rather than /tmp: the worker mounts /tmp as a small tmpfs, which large
// repositories do not fit in.
type SemgrepAdapter struct {
	// clone and run are test seams; nil means the real implementations.
	clone func(ctx context.Context, in gitrepo.Inputs, opts gitrepo.Options) (*gitrepo.Checkout, error)
	run   func(ctx context.Context, dir string, args []string) (stderr string, err error)
}

// Validate checks the repository inputs early and cheaply.
func (a SemgrepAdapter) Validate(_ context.Context, inputs map[string]any) error {
	_, err := gitrepo.ParseInputs(inputs)
	return err
}

// Execute clones, scans and streams one Finding per semgrep result.
func (a SemgrepAdapter) Execute(ctx context.Context, inputs map[string]any, out chan<- connector.Finding) error {
	in, err := gitrepo.ParseInputs(inputs)
	if err != nil {
		return err
	}
	cfgp, err := connector.LoadConfig[semgrepConfig](ctx)
	if err != nil {
		return err
	}
	cfg := normalize(*cfgp)

	workDir := os.Getenv("SEMGREP_WORKDIR")
	if workDir != "" {
		if err := os.MkdirAll(workDir, 0o700); err != nil {
			return fmt.Errorf("semgrep: create work dir: %w", err)
		}
	}

	clone := a.clone
	if clone == nil {
		clone = gitrepo.Clone
	}
	checkout, err := clone(ctx, in, gitrepo.Options{Depth: 1, TempDir: workDir})
	if err != nil {
		return err
	}
	defer func() { _ = checkout.Close() }()

	reportDir, err := os.MkdirTemp(workDir, "oasm-semgrep-report-")
	if err != nil {
		return fmt.Errorf("semgrep: create report dir: %w", err)
	}
	defer func() { _ = os.RemoveAll(reportDir) }()
	reportPath := filepath.Join(reportDir, "report.json")

	run := a.run
	if run == nil {
		run = runSemgrep
	}
	stderr, runErr := run(ctx, checkout.Dir, buildArgs(cfg, reportPath))
	if ctx.Err() != nil {
		return ctx.Err()
	}

	data, readErr := os.ReadFile(reportPath)
	if readErr != nil && !errors.Is(readErr, os.ErrNotExist) {
		return fmt.Errorf("semgrep: read report: %w", readErr)
	}
	// Semgrep exits nonzero on fatal errors only (findings exit 0 without
	// --error). A report with results is still worth keeping when the exit
	// code reflects a partial failure, so only fail when there is no report.
	if runErr != nil && len(bytes.TrimSpace(data)) == 0 {
		return fmt.Errorf("semgrep failed: %w%s", runErr, formatStderr(stderr))
	}
	rep, err := parseReport(data)
	if err != nil {
		return err
	}

	minRank := severityRank(cfg.MinSeverity)
	for _, r := range rep.Results {
		f := toFinding(r, checkout.Dir, checkout.Commit)
		if severityRank(f.Severity) < minRank {
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- f:
		}
	}
	return nil
}

// normalize fills defaults and clamps ranges.
func normalize(cfg semgrepConfig) semgrepConfig {
	cfg.Rules = nonEmpty(cfg.Rules)
	if len(cfg.Rules) == 0 {
		cfg.Rules = defaultRules
	}
	if cfg.Exclude == nil {
		cfg.Exclude = defaultExclude
	}
	cfg.Exclude = nonEmpty(cfg.Exclude)
	if severityRank(cfg.MinSeverity) < 0 {
		cfg.MinSeverity = "info"
	}
	switch {
	case cfg.Jobs <= 0:
		cfg.Jobs = defaultJobs
	case cfg.Jobs > maxJobs:
		cfg.Jobs = maxJobs
	}
	if cfg.MaxTargetBytes <= 0 {
		cfg.MaxTargetBytes = defaultMaxTargetBytes
	}
	switch {
	case cfg.TimeoutSeconds <= 0:
		cfg.TimeoutSeconds = defaultTimeoutSeconds
	case cfg.TimeoutSeconds > maxTimeoutSeconds:
		cfg.TimeoutSeconds = maxTimeoutSeconds
	}
	return cfg
}

// buildArgs assembles the semgrep command line. It runs in the checkout
// directory and scans ".", so reported paths are repository-relative.
func buildArgs(cfg semgrepConfig, reportPath string) []string {
	args := []string{"scan"}
	for _, r := range cfg.Rules {
		args = append(args, "--config", r)
	}
	for _, e := range cfg.Exclude {
		args = append(args, "--exclude", e)
	}
	return append(args,
		"--json",
		"--output", reportPath,
		"--metrics", "off",
		"--disable-version-check",
		"--no-git-ignore",
		"--quiet",
		"--jobs", strconv.Itoa(cfg.Jobs),
		"--max-target-bytes", strconv.Itoa(cfg.MaxTargetBytes),
		"--timeout", strconv.Itoa(cfg.TimeoutSeconds),
		".",
	)
}

// runSemgrep runs the semgrep binary (SEMGREP_BIN, default "semgrep") in dir.
func runSemgrep(ctx context.Context, dir string, args []string) (string, error) {
	bin := os.Getenv("SEMGREP_BIN")
	if bin == "" {
		bin = "semgrep"
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stderr.String(), err
}

func nonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func formatStderr(stderr string) string {
	stderr = strings.TrimSpace(stderr)
	if stderr == "" {
		return ""
	}
	const max = 500
	if len(stderr) > max {
		stderr = stderr[:max] + "…"
	}
	return ": " + stderr
}
