// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

//go:build !windows

package i5harness_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// renderer is a stand-in for `dagu txe review render`: it writes a reviewer DAG
// whose agent step carries prompt, encoded as RenderDAGs encodes it (a JSON
// string), into the --out-dir it is given.
func renderer(t *testing.T, dir, name, prompt string) string {
	t.Helper()
	enc, _ := json.Marshal(prompt)
	path := filepath.Join(dir, name)
	write(t, path, `#!/bin/sh
out=""
while [ $# -gt 0 ]; do [ "$1" = --out-dir ] && out=$2; shift; done
cat > "$out/txe-reviewer-01M00000000000000000000000.yaml" <<'EOF'
steps:
  - id: agent
    with:
      provider: "claude"
      prompt: `+string(enc)+`
EOF
echo "$out"
`)
	require.NoError(t, os.Chmod(path, 0o755))
	return path
}

func promptRecord(t *testing.T, args ...string) (map[string]any, string, int) {
	t.Helper()
	dir := t.TempDir()
	rec := filepath.Join(dir, "prompt.json")
	out, code := tool(t, "pin.py", append([]string{"prompt", "--workdir", filepath.Join(dir, "w"), "--record", rec}, args...)...)
	m := map[string]any{}
	if raw, err := os.ReadFile(rec); err == nil {
		require.NoError(t, json.Unmarshal(raw, &m))
	}
	return m, out, code
}

// R must render the pinned prompt (TrimSpace of prompt.md with CRLF as LF) and
// C must not: otherwise which binary installs the reviewer would not matter.
func TestPinPromptBindsTheReviewerBinary(t *testing.T) {
	dir := t.TempDir()
	pinned := "Read the packet.\r\n- `seal` means the job's result was sealed.\r\n"
	promptFile := write(t, filepath.Join(dir, "prompt.md"), "\n"+pinned+"\n")
	want := sha256Hex(strings.TrimSpace(strings.ReplaceAll(pinned, "\r\n", "\n")))
	r := renderer(t, dir, "dagu-r", strings.TrimSpace(strings.ReplaceAll(pinned, "\r\n", "\n")))
	c := renderer(t, dir, "dagu-c", "Read the packet.")

	m, out, code := promptRecord(t, "--reviewer-bin", r, "--base-bin", c, "--prompt-file", promptFile)
	require.Equal(t, 0, code, out)
	assert.Equal(t, true, m["ok"])
	assert.Equal(t, want, m["expected_rendered_sha256"])
	assert.Equal(t, want, m["reviewer"].(map[string]any)["rendered_prompt_sha256"])
	assert.Equal(t, sha(t, r), m["reviewer"].(map[string]any)["binary_sha256"])

	m, out, code = promptRecord(t, "--reviewer-bin", r, "--base-bin", r, "--prompt-file", promptFile)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "C renders the same prompt as R")
	assert.Equal(t, false, m["ok"])

	m, out, code = promptRecord(t, "--reviewer-bin", c, "--base-bin", c, "--prompt-file", promptFile)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "R does not render the pinned prompt")
	assert.Equal(t, false, m["ok"])
}

// The real renderer of this tree renders its own txe/reviewer/prompt.md: the
// extraction and the expected hash agree with RenderDAGs itself.
func TestPinPromptMatchesTheRealRenderer(t *testing.T) {
	dagu := realDagu(t)
	dir := t.TempDir()
	other := renderer(t, dir, "dagu-c", "an older prompt")
	m, out, code := promptRecord(t, "--reviewer-bin", dagu, "--base-bin", other, "--prompt-file", filepath.Join("..", "reviewer", "prompt.md"))
	require.Equal(t, 0, code, out)
	assert.Equal(t, true, m["ok"])
	assert.Equal(t, m["expected_rendered_sha256"], m["reviewer"].(map[string]any)["rendered_prompt_sha256"])
}

func TestPreflightPrompt(t *testing.T) {
	dir := t.TempDir()
	r := write(t, filepath.Join(dir, "dagu-r"), "reviewer binary")
	wc := write(t, filepath.Join(dir, "dagu-wc"), "worker binary")
	manifest := func(prompt any, pinnedR string) string {
		m := map[string]any{"binaries": map[string]any{
			"R":   map[string]string{"path": r, "sha256": pinnedR},
			"W/C": map[string]string{"path": wc, "sha256": sha(t, wc)}}}
		if prompt != nil {
			m["prompt"] = prompt
		}
		b, _ := json.Marshal(m)
		return write(t, filepath.Join(t.TempDir(), "manifest.json"), string(b))
	}
	good := passingPrompt(sha(t, r), sha(t, wc))
	out, code := tool(t, "preflight.py", "prompt", "--manifest", manifest(good, sha(t, r)), "--reviewer-bin", r)
	require.Equal(t, 0, code, out)

	failed := passingPrompt(sha(t, r), sha(t, wc))
	failed["ok"] = false
	sameAsBase := passingPrompt(sha(t, r), sha(t, wc))
	sameAsBase["base"] = map[string]any{"rendered_prompt_sha256": "p-A"}
	for name, tc := range map[string]struct {
		prompt any
		pinned string
		want   string
	}{
		"no record":          {nil, sha(t, r), "has no prompt record"},
		"failed record":      {failed, sha(t, r), "not a pass"},
		"other reviewer":     {passingPrompt("0000", sha(t, wc)), sha(t, r), "was made for reviewer sha256 0000"},
		"other pinned R":     {good, "1111", "pins R at 1111"},
		"C renders the same": {sameAsBase, sha(t, r), "C renders the same prompt as R"},
		// TXE-9486: in install_differs the control must be the pinned W/C, not any convenient file.
		"control is not W/C": {passingPrompt(sha(t, r), "c"), sha(t, r), "install_differs: the control C is not the manifest's W/C"},
	} {
		out, code := tool(t, "preflight.py", "prompt", "--manifest", manifest(tc.prompt, tc.pinned), "--reviewer-bin", r)
		assert.Equal(t, 2, code, "%s: %s", name, out)
		assert.Contains(t, out, tc.want, name)
	}

	// An absent W/C pin and a control with no hash are not a binding.
	noHash := passingPrompt(sha(t, r), "")
	delete(noHash["base"].(map[string]any), "binary_sha256")
	b, _ := json.Marshal(map[string]any{"prompt": noHash,
		"binaries": map[string]any{"R": map[string]string{"path": r, "sha256": sha(t, r)}}})
	out, code = tool(t, "preflight.py", "prompt", "--manifest", write(t, filepath.Join(t.TempDir(), "manifest.json"), string(b)), "--reviewer-bin", r)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "install_differs: the control C is not the manifest's W/C")
}

// init refuses a manifest without a passing prompt record for its R.
func TestRigInitRequiresThePromptRecord(t *testing.T) {
	f := newFakeRig(t)
	raw, err := os.ReadFile(f.manifest)
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	delete(m, "prompt")
	b, _ := json.Marshal(m)
	f.manifest = write(t, filepath.Join(t.TempDir(), "manifest.json"), string(b))
	out, code := f.init(t)
	assert.NotEqual(t, 0, code)
	assert.Contains(t, out, "has no prompt record")
	assert.NoDirExists(t, f.root)
}

// TXE-9486: once A's prompt ships inside the release, every runtime binary
// renders it. a_in_release requires R and the release worker W to render A and
// the historical control C0 not to.
func TestPinPromptReleaseMode(t *testing.T) {
	dir := t.TempDir()
	promptFile := write(t, filepath.Join(dir, "prompt.md"), "A's prompt\n")
	a := renderer(t, dir, "dagu-a", "A's prompt")
	w := renderer(t, dir, "dagu-w", "A's prompt")
	old := renderer(t, dir, "dagu-c0", "the base prompt")

	m, out, code := promptRecord(t, "--reviewer-bin", a, "--worker-bin", w, "--base-bin", old, "--prompt-file", promptFile)
	require.Equal(t, 0, code, out)
	assert.Equal(t, true, m["ok"])
	assert.Equal(t, "a_in_release", m["mode"])
	assert.Equal(t, sha(t, w), m["worker"].(map[string]any)["binary_sha256"])
	assert.Equal(t, m["expected_rendered_sha256"], m["worker"].(map[string]any)["rendered_prompt_sha256"])

	m, out, code = promptRecord(t, "--reviewer-bin", a, "--worker-bin", old, "--base-bin", old, "--prompt-file", promptFile)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "W (the release worker) does not render")
	assert.Equal(t, false, m["ok"])

	m, out, code = promptRecord(t, "--reviewer-bin", a, "--worker-bin", w, "--base-bin", a, "--prompt-file", promptFile)
	assert.Equal(t, 2, code, out)
	assert.Contains(t, out, "C renders the same")
	assert.Equal(t, false, m["ok"])

	m, out, code = promptRecord(t, "--reviewer-bin", a, "--base-bin", old, "--prompt-file", promptFile)
	require.Equal(t, 0, code, out)
	assert.Equal(t, "install_differs", m["mode"], "without --worker-bin the mode is the old one")
	assert.Nil(t, m["worker"])
}

// releaseManifest is an a_in_release manifest as pin.py manifest writes it: H,
// R and W/C pinned with one release receipt, C0 with another, the prompt record
// and the release_identity block. Each change returns a broken variant.
func releaseManifest(t *testing.T) (map[string]any, string) {
	t.Helper()
	dir := t.TempDir()
	bins, records := map[string]any{}, map[string]any{}
	var r string
	for _, role := range []string{"H", "R", "W/C", "C0"} {
		name := strings.ReplaceAll(role, "/", "")
		body, commit := "release binary "+name, strings.Repeat("a", 40)
		if role == "C0" {
			body, commit = "historical binary", strings.Repeat("b", 40)
		}
		p := write(t, filepath.Join(dir, "dagu-"+name), body)
		if role == "R" {
			r = p
		}
		bins[role] = map[string]any{"path": p, "sha256": sha(t, p)}
		records[name+".json"] = map[string]any{"role": role, "path": p, "sha256": sha(t, p),
			"receipt": map[string]any{"commit": commit}, "commit_evidence": "receipt+tag"}
	}
	pin := func(role string) string { return bins[role].(map[string]any)["sha256"].(string) }
	m := map[string]any{"binaries": bins, "records": records,
		"prompt": map[string]any{"role": "prompt", "ok": true, "mode": "a_in_release", "expected_rendered_sha256": "p-A",
			"reviewer": map[string]any{"binary_sha256": pin("R"), "rendered_prompt_sha256": "p-A"},
			"worker":   map[string]any{"binary_sha256": pin("W/C"), "rendered_prompt_sha256": "p-A"},
			"base":     map[string]any{"binary_sha256": pin("C0"), "rendered_prompt_sha256": "p-base"}},
		"release_identity": map[string]any{"mode": "a_in_release",
			"release_commit": strings.Repeat("a", 40), "control_commit": strings.Repeat("b", 40),
			"release_prompt_sha256": "p-A", "control_prompt_sha256": "p-base", "commit_evidence": "receipt+tag",
			"binaries": map[string]any{"H": pin("H"), "R": pin("R"), "W/C": pin("W/C"), "C0": pin("C0")}}}
	return m, r
}

func TestPreflightPromptReleaseMode(t *testing.T) {
	check := func(m map[string]any, r string) (string, int) {
		b, _ := json.Marshal(m)
		return tool(t, "preflight.py", "prompt", "--manifest", write(t, filepath.Join(t.TempDir(), "manifest.json"), string(b)), "--reviewer-bin", r)
	}
	m, r := releaseManifest(t)
	out, code := check(m, r)
	require.Equal(t, 0, code, out)
	assert.Contains(t, out, "PREFLIGHT OK (a_in_release)")
	assert.Contains(t, out, "not causal proof")

	part := func(m map[string]any, keys ...string) map[string]any {
		for _, k := range keys {
			m = m[k].(map[string]any)
		}
		return m
	}
	for name, tc := range map[string]struct {
		change func(m map[string]any)
		want   string
	}{
		"worker is not W/C": {func(m map[string]any) { part(m, "prompt", "worker")["binary_sha256"] = "0000" },
			"the prompt record's worker is not the manifest's W/C"},
		"worker renders another prompt": {func(m map[string]any) { part(m, "prompt", "worker")["rendered_prompt_sha256"] = "p-base" },
			"the release worker W does not render the pinned prompt"},
		"control is not C0": {func(m map[string]any) {
			part(m, "prompt", "base")["binary_sha256"] = part(m, "binaries", "W/C")["sha256"]
		},
			"the control is not the manifest's pinned C0"},
		"no release_identity": {func(m map[string]any) { delete(m, "release_identity") },
			"the manifest has no release_identity block"},
		"H, R and W/C commits differ": {func(m map[string]any) { part(m, "records", "H.json", "receipt")["commit"] = strings.Repeat("c", 40) },
			"the H receipt's commit is not the release commit"},
		"C0 commit is the release commit": {func(m map[string]any) {
			part(m, "records", "C0.json", "receipt")["commit"] = strings.Repeat("a", 40)
			part(m, "release_identity")["control_commit"] = strings.Repeat("a", 40)
		}, "C0's commit is the release commit"},
		"no C0 pin and no control hash": {func(m map[string]any) {
			delete(part(m, "binaries"), "C0")
			delete(part(m, "prompt", "base"), "binary_sha256")
		}, "the control is not the manifest's pinned C0"},
		"unknown mode": {func(m map[string]any) { part(m, "prompt")["mode"] = "a_maybe" },
			"unknown prompt mode 'a_maybe'"},
	} {
		m, r := releaseManifest(t)
		tc.change(m)
		out, code := check(m, r)
		assert.Equal(t, 2, code, "%s: %s", name, out)
		assert.Contains(t, out, tc.want, name)
	}
}
