// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package worker_test

import (
	"bytes"
	"encoding/base64"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TXE-9007: tunnel-credential.sh takes the staging cluster's binding from txehq/txe
// config/contracts/staging.yaml, read at a freshly fetched origin/main of a txe clone,
// and checks the endpoint before it mints or writes anything. These tests run it
// against a fake kubectl on PATH and a local txe "remote" that the clone's
// github.com/txehq/txe origin is redirected to through the test HOME's git config.
// Nothing real is called. The UIDs are made up: no physical cluster's UID is in this
// repository.

const (
	tcContractUID = "11111111-2222-4333-8444-555555555555"
	tcOtherUID    = "99999999-8888-4777-8666-555555555555"
	tcServer      = "https://127.0.0.1:26443"
	tcOrigin      = "https://github.com/txehq/txe.git"
	// The fake TokenRequest's signature: it must never reach the script's output.
	tcTokenSecret = "SIGNATURE-NEVER-PRINTED"
)

// tcContract is the shape of the real contract's head (txehq/txe
// config/contracts/staging.yaml at 10e2ca2ae0): comments, the cluster block with its
// role-alias context, a description and the identity block, then other blocks.
func tcContract(uid string) string {
	return `# Environment contract — STAGING.

env: staging

# THE ONE BINDING OF WHICH CLUSTER STAGING IS (TXE-8434).
cluster:
  context: txe-staging
  description: Staging cluster (role alias txe-staging; the uid below says which physical cluster)
  identity:
    applicable: true
    namespace: kube-system
    # read it with kubectl --context <ctx> get ns kube-system -o jsonpath='{.metadata.uid}'
    uid: ` + uid + `

alert_routing:
  context: not-this-one
  identity:
    uid: 00000000-0000-4000-8000-000000000000
`
}

type tcRig struct {
	dir, home, txeHome, bin, remote, clone string
	env                                    []string
}

func tcGit(t *testing.T, env []string, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "git %v: %s", args, out)
}

// tcCommit commits contract to the remote's main.
func (r tcRig) tcCommit(t *testing.T, contract string) {
	t.Helper()
	p := filepath.Join(r.remote, "config", "contracts", "staging.yaml")
	require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
	require.NoError(t, os.WriteFile(p, []byte(contract), 0o600))
	tcGit(t, r.env, r.remote, "add", "-A")
	tcGit(t, r.env, r.remote, "commit", "-q", "-m", "contract")
}

func newTCRig(t *testing.T) tcRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the worker scripts run on macOS and Linux only")
	}
	dir := t.TempDir()
	r := tcRig{
		dir: dir, home: filepath.Join(dir, "home"), txeHome: filepath.Join(dir, "home", ".local", "share", "txe-dagu"),
		bin: filepath.Join(dir, "bin"), remote: filepath.Join(dir, "remote"), clone: filepath.Join(dir, "txe"),
	}
	for _, d := range []string{r.home, r.bin, r.remote, r.clone} {
		require.NoError(t, os.MkdirAll(d, 0o700))
	}
	r.env = []string{
		"HOME=" + r.home, "PATH=" + r.bin + ":/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1",
		"TXE_DAGU_HOME=" + r.txeHome, "TXE_DAGU_TXE_REPO=" + r.clone, "FAKE_KUBECTL_STATE=" + dir,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
	}
	// The clone's origin is the real repository's URL; the test HOME's git config
	// sends it to the local remote.
	require.NoError(t, os.WriteFile(filepath.Join(r.home, ".gitconfig"),
		[]byte("[url \""+r.remote+"\"]\n\tinsteadOf = "+tcOrigin+"\n[init]\n\tdefaultBranch = main\n"), 0o600))
	tcGit(t, r.env, r.remote, "init", "-q", "-b", "main")
	r.tcCommit(t, tcContract(tcContractUID))
	tcGit(t, r.env, r.clone, "init", "-q")
	tcGit(t, r.env, r.clone, "remote", "add", "origin", tcOrigin)

	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1893456000,"sub":"system:serviceaccount:dagu:dagu-tunnel"}`))
	r.set(t, "token", "eyJhbGciOiJub25lIn0."+payload+"."+tcTokenSecret)
	r.set(t, "uid", tcContractUID)
	r.set(t, "server", tcServer)
	r.set(t, "ready", "true\nfalse")
	r.set(t, "context", "txe-staging")
	// The fake answers each call the script makes and records its argv. It fails
	// loudly on anything else.
	script := `#!/usr/bin/env bash
set -euo pipefail
s="$FAKE_KUBECTL_STATE"
printf '%s\n' "$*" >>"$s/calls"
a="$*"
ctx="$(cat "$s/context")"
case "$a" in
  "config view --minify --flatten --context $ctx -o jsonpath={.clusters[0].cluster.server}") cat "$s/server" ;;
  "config view --minify --flatten --context $ctx -o jsonpath={.clusters[0].cluster.certificate-authority-data}") printf 'Q0EtREFUQQ==' ;;
  "config view --minify --flatten --context "*) echo "error: context was not found for specified context" >&2; exit 1 ;;
  "config view --kubeconfig "*" -o jsonpath={.clusters[0].cluster.server}") printf 'https://old.example.invalid' ;;
  "--context $ctx get ns kube-system -o jsonpath={.metadata.uid}") cat "$s/uid" ;;
  "--context $ctx -n dagu get endpointslices -l kubernetes.io/service-name=dagu "*) cat "$s/ready" ;;
  "--context $ctx -n dagu create token dagu-tunnel --duration "*) cat "$s/token" ;;
  "--kubeconfig "*" -n dagu auth can-i create pods --subresource=portforward") echo yes ;;
  "--kubeconfig "*" -n dagu auth can-i get secrets") echo no; exit 1 ;;
  "--kubeconfig "*" -n dagu get svc/dagu -o name") echo service/dagu ;;
  *) echo "fake kubectl: unexpected: $a" >&2; exit 99 ;;
esac
`
	require.NoError(t, os.WriteFile(filepath.Join(r.bin, "kubectl"), []byte(script), 0o700))
	return r
}

func (r tcRig) set(t *testing.T, name, value string) {
	t.Helper()
	require.NoError(t, os.WriteFile(filepath.Join(r.dir, name), []byte(value), 0o600))
}

func (r tcRig) calls(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(r.dir, "calls"))
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(t, err)
	return string(b)
}

func (r tcRig) kubeconfig() string { return filepath.Join(r.txeHome, "tunnel", "kubeconfig") }

// run runs tunnel-credential.sh with args (and extra environment) and returns its
// combined output and exit error.
func (r tcRig) run(t *testing.T, extra []string, args ...string) (string, error) {
	t.Helper()
	script, err := filepath.Abs("tunnel-credential.sh")
	require.NoError(t, err)
	cmd := exec.Command("bash", append([]string{script}, args...)...)
	cmd.Env = append(append([]string{}, r.env...), extra...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return out.String(), err
}

// tunnelFiles lists the files in the tunnel directory (none when it does not exist).
func (r tcRig) tunnelFiles(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(r.kubeconfig()))
	if os.IsNotExist(err) {
		return nil
	}
	require.NoError(t, err)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// T1: the contract's UID, the named server and a ready hub give a credential, and the
// token never reaches the output. On main this is refused: lib.sh compared the
// cluster with a hard-coded UID of the cluster staging left.
func TestTunnelCredentialBindsToTheContract(t *testing.T) {
	r := newTCRig(t)
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	assert.Contains(t, out, "context txe-staging, kube-system UID "+tcContractUID)
	assert.Contains(t, out, "server   "+tcServer)
	assert.Contains(t, out, "1 ready endpoint(s)")
	assert.Contains(t, out, "backup   none")
	assert.NotContains(t, out, tcTokenSecret)
	b, err := os.ReadFile(r.kubeconfig())
	require.NoError(t, err)
	assert.Contains(t, string(b), `"server": "`+tcServer+`"`)
	assert.Contains(t, string(b), tcTokenSecret)
	st, err := os.Stat(r.kubeconfig())
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	exp, err := os.ReadFile(r.kubeconfig() + ".expires")
	require.NoError(t, err)
	assert.Equal(t, "1893456000\n", string(exp))
	// The context came from the contract, not from a name in this kit.
	assert.Contains(t, r.calls(t), "--context txe-staging -n dagu create token dagu-tunnel")
}

// The clone's origin/main is fetched before it is read: a clone whose ref still holds
// the previous binding is brought up to the remote's, and a fetch that fails refuses.
func TestTunnelCredentialFetchesTheContract(t *testing.T) {
	r := newTCRig(t)
	r.tcCommit(t, tcContract(tcOtherUID))
	tcGit(t, r.env, r.clone, "fetch", "-q", "origin", "+refs/heads/main:refs/remotes/origin/main")
	r.tcCommit(t, tcContract(tcContractUID)) // the move, after the clone last fetched
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	assert.Contains(t, out, tcContractUID)

	require.NoError(t, os.RemoveAll(r.remote))
	out, err = r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "staging binding refused: git fetch")
}

// T2: a cluster that answers with another UID is refused before any token is asked
// for, and an existing credential is left exactly as it was, with no backup.
func TestTunnelCredentialRefusesAnotherCluster(t *testing.T) {
	r := newTCRig(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	require.NoError(t, os.WriteFile(r.kubeconfig(), []byte("old"), 0o600))
	r.set(t, "uid", tcOtherUID)
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "reaches kube-system UID "+tcOtherUID+", not the contract's "+tcContractUID)
	assert.NotContains(t, r.calls(t), "create token")
	b, err := os.ReadFile(r.kubeconfig())
	require.NoError(t, err)
	assert.Equal(t, "old", string(b))
	assert.Equal(t, []string{"kubeconfig"}, r.tunnelFiles(t))
}

// T3: a binding that cannot be read or placed is refused before kubectl is called.
func TestTunnelCredentialRefusesAnUnreadableBinding(t *testing.T) {
	for name, tc := range map[string]struct {
		prep func(t *testing.T, r tcRig)
		env  []string
		want string
	}{
		"no clone given": {env: []string{"TXE_DAGU_TXE_REPO="}, want: "no txehq/txe clone given"},
		"not a clone":    {env: []string{"TXE_DAGU_TXE_REPO=/nonexistent/txe"}, want: "is not a txehq/txe clone"},
		"another origin": {
			prep: func(t *testing.T, r tcRig) {
				tcGit(t, r.env, r.clone, "remote", "set-url", "origin", "https://github.com/someone/txe.git")
			},
			want: "not github.com/txehq/txe",
		},
		"uid given twice": {
			prep: func(t *testing.T, r tcRig) {
				r.tcCommit(t, strings.Replace(tcContract(tcContractUID), "    namespace:", "    uid: "+tcOtherUID+"\n    namespace:", 1))
			},
			want: "cluster.identity.uid is given twice",
		},
		"identity not applicable": {
			prep: func(t *testing.T, r tcRig) {
				r.tcCommit(t, strings.Replace(tcContract(tcContractUID), "applicable: true", "applicable: false", 1))
			},
			want: "applicable is 'false', not true",
		},
		"uid not a UUID": {
			prep: func(t *testing.T, r tcRig) { r.tcCommit(t, tcContract("not-a-uid")) },
			want: "is not a UUID",
		},
		"no cluster block": {
			prep: func(t *testing.T, r tcRig) { r.tcCommit(t, "env: staging\n") },
			want: "0 top-level cluster blocks",
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newTCRig(t)
			if tc.prep != nil {
				tc.prep(t, r)
			}
			out, err := r.run(t, tc.env, "--expect-server", tcServer)
			require.Error(t, err)
			assert.Contains(t, out, tc.want)
			assert.Empty(t, r.calls(t), "kubectl was called before the binding was read")
			assert.Empty(t, r.tunnelFiles(t))
		})
	}
}

// T4: --expect-server is required, and a context whose server differs is refused
// before the cluster is asked anything.
func TestTunnelCredentialRefusesAnUnnamedOrOtherServer(t *testing.T) {
	r := newTCRig(t)
	out, err := r.run(t, nil)
	require.Error(t, err)
	assert.Contains(t, out, "--expect-server URL is required")
	assert.Empty(t, r.calls(t))

	out, err = r.run(t, nil, "--expect-server", "https://127.0.0.1:16443")
	require.Error(t, err)
	assert.Contains(t, out, "server is "+tcServer+", not --expect-server https://127.0.0.1:16443")
	assert.NotContains(t, r.calls(t), "get ns kube-system")
	assert.NotContains(t, r.calls(t), "create token")

	// A trailing slash is the only difference allowed.
	out, err = r.run(t, nil, "--expect-server", tcServer+"/")
	require.NoError(t, err, out)
}

// T5: a cluster where svc/dagu has no ready endpoint has no hub to forward to
// (TXE-9003), so no token is asked for. On main the token was minted regardless.
func TestTunnelCredentialRefusesAClusterWithNoHub(t *testing.T) {
	for name, ready := range map[string]string{"no endpoints": "", "none ready": "false\nfalse"} {
		t.Run(name, func(t *testing.T) {
			r := newTCRig(t)
			r.set(t, "ready", ready)
			out, err := r.run(t, nil, "--expect-server", tcServer)
			require.Error(t, err)
			assert.Contains(t, out, "svc/dagu in dagu on context txe-staging has no ready endpoint")
			assert.NotContains(t, r.calls(t), "create token")
			assert.Empty(t, r.tunnelFiles(t))
		})
	}
}

// T6: the credential it replaces is backed up, mode 0600, with its expiry; the
// printed rollback holds no secret and, run as printed, puts both files back. On
// main the old credential was overwritten with no copy.
func TestTunnelCredentialBacksUpAndPrintsTheRollback(t *testing.T) {
	r := newTCRig(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	oldCfg, oldExp := `{"old":"OLD-TOKEN-NEVER-PRINTED"}`, "1700000000\n"
	require.NoError(t, os.WriteFile(r.kubeconfig(), []byte(oldCfg), 0o600))
	require.NoError(t, os.WriteFile(r.kubeconfig()+".expires", []byte(oldExp), 0o644))
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	assert.NotContains(t, out, tcTokenSecret)
	assert.NotContains(t, out, "OLD-TOKEN-NEVER-PRINTED")

	baks, err := filepath.Glob(r.kubeconfig() + ".bak-*")
	require.NoError(t, err)
	require.Len(t, baks, 1)
	ebaks, err := filepath.Glob(r.kubeconfig() + ".expires.bak-*")
	require.NoError(t, err)
	require.Len(t, ebaks, 1)
	for file, want := range map[string]string{baks[0]: oldCfg, ebaks[0]: oldExp} {
		b, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Equal(t, want, string(b))
		st, err := os.Stat(file)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o600), st.Mode().Perm(), file)
	}
	assert.Contains(t, out, "backup   "+baks[0]+" (server https://old.example.invalid)")

	m := regexp.MustCompile(`(?m)^rollback (.+)$`).FindStringSubmatch(out)
	require.NotNil(t, m, out)
	assert.Contains(t, m[1], baks[0])
	assert.Contains(t, m[1], ebaks[0])
	cmd := exec.Command("bash", "-c", m[1])
	cmd.Env = r.env
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, string(b))
	cfg, err := os.ReadFile(r.kubeconfig())
	require.NoError(t, err)
	assert.Equal(t, oldCfg, string(cfg))
	exp, err := os.ReadFile(r.kubeconfig() + ".expires")
	require.NoError(t, err)
	assert.Equal(t, oldExp, string(exp))
}

// A candidate that fails its last proof replaces nothing and makes no backup.
func TestTunnelCredentialRefusedCandidateReplacesNothing(t *testing.T) {
	r := newTCRig(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	require.NoError(t, os.WriteFile(r.kubeconfig(), []byte("old"), 0o600))
	// The candidate cannot get svc/dagu: the proof that runs last before the backup.
	fake := filepath.Join(r.bin, "kubectl")
	b, err := os.ReadFile(fake)
	require.NoError(t, err)
	edited := bytes.Replace(b, []byte(`-o name") echo service/dagu ;;`), []byte(`-o name") exit 1 ;;`), 1)
	require.NotEqual(t, b, edited)
	require.NoError(t, os.WriteFile(fake, edited, 0o700))
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "cannot get svc/dagu")
	assert.Equal(t, []string{"kubeconfig"}, r.tunnelFiles(t))
	cfg, err := os.ReadFile(r.kubeconfig())
	require.NoError(t, err)
	assert.Equal(t, "old", string(cfg))
}

// A backup that fails after another was made (the expiry file cannot be read)
// replaces nothing and removes the backup it had made.
func TestTunnelCredentialFailedBackupReplacesNothing(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode-0000 file")
	}
	r := newTCRig(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	require.NoError(t, os.WriteFile(r.kubeconfig(), []byte("old"), 0o600))
	require.NoError(t, os.WriteFile(r.kubeconfig()+".expires", []byte("1700000000\n"), 0o000))
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "could not back up "+r.kubeconfig()+".expires")
	assert.ElementsMatch(t, []string{"kubeconfig", "kubeconfig.expires"}, r.tunnelFiles(t))
	cfg, err := os.ReadFile(r.kubeconfig())
	require.NoError(t, err)
	assert.Equal(t, "old", string(cfg))
}

// T7, the class check: no file of this kit names a physical cluster, by kube-system
// UID or by a physical context name. Which cluster staging is lives in txehq/txe's
// contract alone; the next file that copies one fails here. The tests are exempt:
// their UIDs are made up, and this list has to name the contexts it refuses.
func TestNoPhysicalClusterIsNamedInTheKit(t *testing.T) {
	uuid := regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	physical := []string{"capso-txe-development", "capso-development", "txe-hivelocity"}
	files := 0
	require.NoError(t, filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasSuffix(p, "_test.go") {
			return err
		}
		files++
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		assert.Empty(t, uuid.FindAllString(string(b), -1), "%s names a UUID; bind to txehq/txe config/contracts/staging.yaml instead", p)
		for _, name := range physical {
			assert.False(t, strings.Contains(string(b), name), "%s names the physical context %s", p, name)
		}
		return nil
	}))
	// The walk saw the kit, so a broken walk cannot pass by finding nothing.
	assert.Greater(t, files, 10)
}

// T8: the parser reads the real contract's shape, the cluster block's own keys only,
// and prints the commit it read.
func TestStagingBindingReadsTheContractShape(t *testing.T) {
	r := newTCRig(t)
	py, err := filepath.Abs("staging_binding.py")
	require.NoError(t, err)
	cmd := exec.Command("python3", "-I", py, r.clone)
	cmd.Env = r.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), stderr.String())
	f := strings.Split(strings.TrimSuffix(stdout.String(), "\n"), "\t")
	require.Len(t, f, 5, stdout.String())
	assert.Equal(t, []string{"txe-staging", tcContractUID, "kube-system"}, f[:3])
	assert.Regexp(t, `^[0-9a-f]{40}$`, f[3])
	assert.Regexp(t, `^\d{4}-\d{2}-\d{2}T`, f[4])
}
