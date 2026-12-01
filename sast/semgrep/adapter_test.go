package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/oasm-platform/oasm-connectors/sdk/connector"
	"github.com/oasm-platform/oasm-connectors/sdk/gitrepo"
)

const sampleReport = `{
  "results": [
    {
      "check_id": "python.django.security.injection.sql.sql-injection-using-raw",
      "path": "app/views.py",
      "start": {"line": 42, "col": 5},
      "end": {"line": 44, "col": 9},
      "extra": {
        "message": "User input flows into a raw SQL query.",
        "severity": "ERROR",
        "metadata": {
          "cwe": ["CWE-89: Improper Neutralization of Special Elements used in an SQL Command"],
          "owasp": ["A03:2021 - Injection"],
          "references": ["https://docs.djangoproject.com/en/stable/topics/security/"],
          "category": "security",
          "confidence": "HIGH",
          "technology": ["django"],
          "source": "https://semgrep.dev/r/python.django.security.injection.sql.sql-injection-using-raw"
        }
      }
    },
    {
      "check_id": "generic.ci.no-latest-tag",
      "path": "Dockerfile",
      "start": {"line": 1},
      "end": {"line": 1},
      "extra": {
        "message": "Pin the base image.",
        "severity": "INFO",
        "fix": "FROM alpine:3.22",
        "metadata": {"cwe": "CWE-1104: Use of Unmaintained Third Party Components", "technology": "docker"}
      }
    }
  ],
  "errors": []
}`

// fakeAdapter wires a checkout dir and a semgrep run that writes `report` to
// the --output path it is given, recording the args.
func fakeAdapter(t *testing.T, report string, runErr error) (SemgrepAdapter, *[]string, *gitrepo.Options) {
	t.Helper()
	dir := t.TempDir()
	var gotArgs []string
	var gotOpts gitrepo.Options
	return SemgrepAdapter{
		clone: func(_ context.Context, _ gitrepo.Inputs, opts gitrepo.Options) (*gitrepo.Checkout, error) {
			gotOpts = opts
			return &gitrepo.Checkout{Dir: dir, Commit: "c0ffee"}, nil
		},
		run: func(_ context.Context, runDir string, args []string) (string, error) {
			if runDir != dir {
				t.Fatalf("semgrep ran in %q, want checkout %q", runDir, dir)
			}
			gotArgs = args
			if report != "" {
				for i, a := range args {
					if a == "--output" {
						if err := os.WriteFile(args[i+1], []byte(report), 0o600); err != nil {
							t.Fatal(err)
						}
					}
				}
			}
			if runErr != nil {
				return "boom on stderr", runErr
			}
			return "", nil
		},
	}, &gotArgs, &gotOpts
}

func collect(t *testing.T, a SemgrepAdapter, ctx context.Context, inputs map[string]any) ([]connector.Finding, error) {
	t.Helper()
	out := make(chan connector.Finding, 16)
	err := a.Execute(ctx, inputs, out)
	close(out)
	var findings []connector.Finding
	for f := range out {
		findings = append(findings, f)
	}
	return findings, err
}

var validInputs = map[string]any{"repository": "https://github.com/acme/web", "ref": "main"}

func TestExecuteStreamsFindings(t *testing.T) {
	a, args, _ := fakeAdapter(t, sampleReport, nil)
	findings, err := collect(t, a, context.Background(), validInputs)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(findings))
	}

	f := findings[0]
	if f.Name != "SAST: sql-injection-using-raw (python.django.security.injection.sql)" {
		t.Errorf("name = %q", f.Name)
	}
	if f.Severity != "high" {
		t.Errorf("severity = %q, want high", f.Severity)
	}
	if f.FilePath != "app/views.py" || f.LineStart != 42 || f.LineEnd != 44 || f.Commit != "c0ffee" {
		t.Errorf("location = %s:%d-%d@%s", f.FilePath, f.LineStart, f.LineEnd, f.Commit)
	}
	if !slices.Equal(f.CWEID, []string{"CWE-89"}) {
		t.Errorf("cwe = %v", f.CWEID)
	}
	if f.Confidence != 90 {
		t.Errorf("confidence = %v", f.Confidence)
	}
	if f.Fingerprint != "python.django.security.injection.sql.sql-injection-using-raw:app/views.py:42" {
		t.Errorf("fingerprint = %q", f.Fingerprint)
	}
	for _, tag := range []string{"sast", "semgrep", "security", "django", "owasp:A03:2021 - Injection"} {
		if !slices.Contains(f.Tags, tag) {
			t.Errorf("tags %v missing %q", f.Tags, tag)
		}
	}
	if len(f.References) != 2 {
		t.Errorf("references = %v", f.References)
	}
	if err := f.Validate(); err != nil {
		t.Errorf("finding invalid: %v", err)
	}

	g := findings[1]
	if g.Severity != "info" || !slices.Equal(g.CWEID, []string{"CWE-1104"}) || !strings.Contains(g.Solution, "FROM alpine:3.22") {
		t.Errorf("second finding = %+v", g)
	}

	for _, want := range []string{"--config", "p/default", "--metrics", "off", "--json", "."} {
		if !slices.Contains(*args, want) {
			t.Errorf("args %v missing %q", *args, want)
		}
	}
}

func TestMinSeverityFilters(t *testing.T) {
	a, _, _ := fakeAdapter(t, sampleReport, nil)
	ctx := connector.WithConfig(context.Background(), `{"minSeverity":"medium"}`)
	findings, err := collect(t, a, ctx, validInputs)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || findings[0].Severity != "high" {
		t.Fatalf("got %+v, want only the high finding", findings)
	}
}

func TestCustomRulesAndExclude(t *testing.T) {
	a, args, _ := fakeAdapter(t, `{"results":[]}`, nil)
	ctx := connector.WithConfig(context.Background(), `{"rules":["p/owasp-top-ten"," p/golang "],"exclude":["testdata"],"jobs":99}`)
	if _, err := collect(t, a, ctx, validInputs); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(*args, " ")
	for _, want := range []string{"--config p/owasp-top-ten", "--config p/golang", "--exclude testdata", "--jobs 8"} {
		if !strings.Contains(joined, want) {
			t.Errorf("args %q missing %q", joined, want)
		}
	}
	if strings.Contains(joined, "p/default") || strings.Contains(joined, "node_modules") {
		t.Errorf("defaults not replaced: %q", joined)
	}
}

func TestWorkDirUsedForCheckout(t *testing.T) {
	work := filepath.Join(t.TempDir(), "work")
	t.Setenv("SEMGREP_WORKDIR", work)
	a, _, opts := fakeAdapter(t, `{"results":[]}`, nil)
	if _, err := collect(t, a, context.Background(), validInputs); err != nil {
		t.Fatal(err)
	}
	if opts.TempDir != work || opts.Depth != 1 {
		t.Errorf("clone opts = %+v", *opts)
	}
	if _, err := os.Stat(work); err != nil {
		t.Errorf("work dir not created: %v", err)
	}
}

func TestRunFailureWithoutReport(t *testing.T) {
	a, _, _ := fakeAdapter(t, "", errors.New("exit status 2"))
	_, err := collect(t, a, context.Background(), validInputs)
	if err == nil || !strings.Contains(err.Error(), "boom on stderr") {
		t.Fatalf("err = %v, want semgrep failure with stderr", err)
	}
}

func TestRunFailureWithReportKeepsResults(t *testing.T) {
	a, _, _ := fakeAdapter(t, sampleReport, errors.New("exit status 2"))
	findings, err := collect(t, a, context.Background(), validInputs)
	if err != nil || len(findings) != 2 {
		t.Fatalf("findings=%d err=%v, want 2 findings and no error", len(findings), err)
	}
}

func TestInvalidInputs(t *testing.T) {
	a := SemgrepAdapter{}
	if err := a.Validate(context.Background(), map[string]any{"repository": "file:///etc"}); err == nil {
		t.Fatal("file:// repository accepted")
	}
}

func TestSeverityMapping(t *testing.T) {
	cases := map[string]string{
		"CRITICAL": "critical", "ERROR": "high", "high": "high",
		"WARNING": "medium", "MEDIUM": "medium", "LOW": "low", "INFO": "info", "": "info",
	}
	for in, want := range cases {
		if got := severityFor(in); got != want {
			t.Errorf("severityFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRelativePathStripsAbsoluteCheckout(t *testing.T) {
	if got := relativePath("/work/oasm-repo-1/src/a.go", "/work/oasm-repo-1"); got != "src/a.go" {
		t.Errorf("got %q", got)
	}
	if got := relativePath("src/a.go", "/work/oasm-repo-1"); got != "src/a.go" {
		t.Errorf("got %q", got)
	}
}
