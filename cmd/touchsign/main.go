// Command touchsign is TouchSign's CLI entry point. It ties together the
// registry, verify, anomaly, policy, and report packages into a single
// `touchsign check` invocation suitable for a local run or a GitHub Actions
// step (see action.yml at the repository root).
//
// This file has been written but never compiled or executed. See the
// repository README for the full list of commands that would need to be
// run before it could be (go mod tidy, go build ./...).
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/mstone/touchsign/internal/anomaly"
	"github.com/mstone/touchsign/internal/policy"
	"github.com/mstone/touchsign/internal/registry"
	"github.com/mstone/touchsign/internal/report"
	"github.com/mstone/touchsign/internal/verify"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "check":
		if err := runCheck(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "touchsign check: error:", err)
			os.Exit(1)
		}
	case "help", "-h", "--help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "touchsign: unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `touchsign - verification, policy, and anomaly-detection layer on top of
git's native FIDO2/SSH commit signing.

Usage:

  touchsign check --repo . --base <sha> --head <sha> \
      --policy policy.yaml --registry allowed_signers \
      [--min-gap-ms 300] [--report touchsign-report.json] [--post-comment]

Commands:
  check   Verify every commit in a range, run anomaly detection, evaluate
          policy, print a summary, and write a JSON report.
  help    Show this message.`)
}

func runCheck(args []string) error {
	fs := flag.NewFlagSet("check", flag.ContinueOnError)

	repoPath := fs.String("repo", ".", "path to the git repository to check")
	baseSHA := fs.String("base", "", "base commit SHA (exclusive) of the range to check")
	headSHA := fs.String("head", "", "head commit SHA (inclusive) of the range to check")
	policyPath := fs.String("policy", "policy.yaml", "path to the TouchSign policy YAML file")
	registryPath := fs.String("registry", "allowed_signers", "path to the allowed_signers registry file (informational; git itself must already be configured with gpg.ssh.allowedSignersFile for verify-commit to use it)")
	minGapMs := fs.Int("min-gap-ms", anomaly.DefaultMinPlausibleGapMs, "minimum plausible milliseconds between two touch-required signatures from the same signer")
	reportPath := fs.String("report", "touchsign-report.json", "path to write the JSON report to")
	postComment := fs.Bool("post-comment", false, "post the report summary as a PR comment via the GitHub API (requires GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_EVENT_PATH)")

	if err := fs.Parse(args); err != nil {
		return err
	}

	if *baseSHA == "" || *headSHA == "" {
		return fmt.Errorf("--base and --head are both required")
	}

	ctx := context.Background()

	// Load the registry mainly for CLI-side sanity checking / reporting of
	// enrolled principals; actual signature verification is delegated to
	// git itself via the verify package, which relies on git already being
	// configured with gpg.ssh.allowedSignersFile pointing at this same
	// file.
	reg, err := registry.Load(*registryPath)
	if err != nil {
		return fmt.Errorf("loading registry: %w", err)
	}
	fmt.Fprintf(os.Stderr, "touchsign: loaded %d signer(s) from %s\n", reg.EntryCount(), *registryPath)

	pol, err := policy.Load(*policyPath)
	if err != nil {
		return fmt.Errorf("loading policy: %w", err)
	}

	v := verify.NewVerifier()
	commits, err := v.VerifyRange(ctx, *repoPath, *baseSHA, *headSHA)
	if err != nil {
		return fmt.Errorf("verifying commit range: %w", err)
	}

	anomalies := anomaly.DetectTimingAnomalies(commits, *minGapMs)

	changedFiles, err := changedFilesInRange(ctx, *repoPath, *baseSHA, *headSHA)
	if err != nil {
		return fmt.Errorf("listing changed files: %w", err)
	}

	policyResult := policy.Evaluate(changedFiles, commits, anomalies, pol.Rules)

	rep := report.Build(*repoPath, *baseSHA, *headSHA, commits, anomalies, policyResult)

	fmt.Println(rep.Summary())

	if err := rep.WriteJSON(*reportPath); err != nil {
		return fmt.Errorf("writing report: %w", err)
	}
	fmt.Fprintf(os.Stderr, "touchsign: wrote report to %s\n", *reportPath)

	if *postComment {
		if err := report.PostPRComment(ctx, rep); err != nil {
			return fmt.Errorf("posting PR comment: %w", err)
		}
		fmt.Fprintln(os.Stderr, "touchsign: posted report as a PR comment")
	}

	if !policyResult.Allowed {
		return fmt.Errorf("policy check failed (%d violation(s))", len(policyResult.Violations))
	}

	return nil
}

// changedFilesInRange shells out to `git diff --name-only base..head` to
// get the list of files a PR touches, for policy path-glob matching. This
// is deliberately simple (no rename detection beyond what git's default
// diff already resolves) since policy rules key off destination paths.
func changedFilesInRange(ctx context.Context, repoPath, baseSHA, headSHA string) ([]string, error) {
	// NOTE: intentionally reuses the same os/exec pattern as internal/verify
	// rather than importing an exec helper from that package, to keep
	// cmd/touchsign's dependency on internal/verify limited to its exported
	// verification API.
	out, err := runGit(ctx, repoPath, "diff", "--name-only", fmt.Sprintf("%s..%s", baseSHA, headSHA))
	if err != nil {
		return nil, err
	}
	return splitNonEmptyLines(out), nil
}

// runGit shells out to the git CLI, returning combined stdout on success or
// a wrapped error including stderr on failure.
func runGit(ctx context.Context, dir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = dir

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git %s: %w (stderr: %s)", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func splitNonEmptyLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == '\n' {
			line := s[start:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			if line != "" {
				out = append(out, line)
			}
			start = i + 1
		}
	}
	return out
}
