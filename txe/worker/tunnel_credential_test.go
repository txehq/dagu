// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package worker_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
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

// tcRefs lists every ref of repo with its commit, HEAD included.
func tcRefs(t *testing.T, repo string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repo, "for-each-ref", "--format=%(refname) %(objectname) %(symref)").Output()
	require.NoError(t, err)
	head, _ := exec.Command("git", "-C", repo, "symbolic-ref", "-q", "HEAD").Output()
	return string(out) + "HEAD " + string(head)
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
		"HOME=" + r.home, "PATH=" + r.bin + ":/usr/bin:/bin", "GIT_CONFIG_NOSYSTEM=1", "GIT_ALLOW_PROTOCOL=file",
		"TXE_DAGU_HOME=" + r.txeHome, "TXE_DAGU_TXE_REPO=" + r.clone, "FAKE_KUBECTL_STATE=" + dir,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
	}
	require.NoError(t, os.WriteFile(filepath.Join(r.home, ".gitconfig"), []byte("[init]\n\tdefaultBranch = main\n"), 0o600))
	tcGit(t, r.env, r.remote, "init", "-q", "-b", "main")
	r.tcCommit(t, tcContract(tcContractUID))
	tcGit(t, r.env, r.clone, "init", "-q")
	tcGit(t, r.env, r.clone, "remote", "add", "origin", r.remote)

	r.set(t, "uid", tcContractUID)
	r.set(t, "server", tcServer)
	r.set(t, "ready", "true\nfalse")
	r.set(t, "context", "txe-staging")
	r.set(t, "can-i-secrets", "no")
	r.set(t, "get-url", tcOrigin)
	r.set(t, "remote-path", r.remote)
	r.set(t, "rand", " a1 b2 c3 d4\n")
	// The fake answers each call the script makes and records its argv. It fails
	// loudly on anything else. A file fail-<read> makes that read print its usual
	// answer and still exit 1, as a kubectl that half-fails would. Without --raw,
	// kubectl config view prints DATA+OMITTED for certificate data, as the real one does.
	//
	// It also plays the API server's side of a bound token (TXE-9528). A Secret it
	// creates is a file secrets/<name> holding its UID. A TokenRequest bound to a
	// Secret yields a token whose claims name it and whose signature ends in -<name>,
	// and a plain one yields an unbound token; token-claims, when it exists, is the
	// payload instead. auth whoami answers a token bound to a Secret that exists, or an
	// unbound one, and a bound token whose Secret is gone gets 401, as the real API
	// server does; whoami-<name> (or whoami-unbound) forces its answer: ok, 401, 403,
	// network or timeout.
	script := `#!/usr/bin/env bash
set -euo pipefail
s="$FAKE_KUBECTL_STATE"
printf '%s\n' "$*" >>"$s/calls"
a="$*"
ctx="$(cat "$s/context")"
mkdir -p "$s/secrets"
b64url() { base64 | tr '+/' '-_' | tr -d '=\n'; }
# The Secret a kubeconfig's token is bound to, from its signature ("" when unbound).
bound_name() { grep -o '` + tcTokenSecret + `[a-z0-9-]*' "$1" | head -1 | sed 's/^` + tcTokenSecret + `-\{0,1\}//'; }
answer() { # answer READ OUTPUT...: print, then fail when fail-READ exists
  local read="$1"; shift
  printf '%s' "$*"
  if [ -e "$s/fail-$read" ]; then echo "fake kubectl: $read failed" >&2; exit 1; fi
}
case "$a" in
  "config view --minify --flatten --raw --context $ctx -o jsonpath={.clusters[0].cluster.server}") answer server "$(cat "$s/server")" ;;
  "config view --minify --flatten --raw --context $ctx -o jsonpath={.clusters[0].cluster.certificate-authority-data}") answer ca 'Q0EtREFUQQ==' ;;
  "config view --minify --flatten --context $ctx -o jsonpath={.clusters[0].cluster.certificate-authority-data}") printf 'DATA+OMITTED' ;;
  "config view --minify --flatten "*) echo "error: context was not found for specified context" >&2; exit 1 ;;
  "config view --kubeconfig "*" -o jsonpath={.clusters[0].cluster.server}")
    v="$(sed -n 's/.*"server": "\([^"]*\)".*/\1/p' "$4" | head -1)"
    printf '%s' "${v:-https://old.example.invalid}" ;;
  "--context $ctx get ns kube-system -o jsonpath={.metadata.uid}") answer uid "$(cat "$s/uid")" ;;
  "--context $ctx -n dagu get endpointslices -l kubernetes.io/service-name=dagu "*) answer ready "$(cat "$s/ready")" ;;
  "--context $ctx create -f - -o jsonpath={.metadata.uid}")
    m="$(cat)"
    name="$(printf '%s' "$m" | grep -o '"name":"[^"]*"' | head -1 | cut -d'"' -f4)"
    printf '%s' "$m" >"$s/manifest-$name"
    [ ! -e "$s/fail-binding-create" ] || { echo "Error from server (Forbidden): secrets is forbidden" >&2; exit 1; }
    [ ! -e "$s/secrets/$name" ] || { echo "Error from server (AlreadyExists): secrets \"$name\" already exists" >&2; exit 1; }
    uid="uid-$name"
    printf '%s' "$uid" >"$s/secrets/$name"
    # The create was accepted, then kubectl failed: the Secret exists, no UID came back.
    [ ! -e "$s/fail-binding-create-after" ] || { echo "error: unexpected EOF" >&2; exit 1; }
    printf '%s' "$uid" ;;
  "--context $ctx -n dagu create token dagu-tunnel --duration "*)
    [ ! -e "$s/fail-token" ] || { echo "error: failed to create token" >&2; exit 1; }
    name="" uid=""
    if [[ "$a" =~ --bound-object-kind\ Secret\ --bound-object-name\ ([^ ]+)\ --bound-object-uid\ ([^ ]+) ]]; then
      name="${BASH_REMATCH[1]}" uid="${BASH_REMATCH[2]}"
    fi
    if [ -e "$s/token-claims" ]; then
      claims="$(cat "$s/token-claims")"
    elif [ -n "$name" ]; then
      claims='{"exp":1893456000,"sub":"system:serviceaccount:dagu:dagu-tunnel","kubernetes.io":{"namespace":"dagu","serviceaccount":{"name":"dagu-tunnel"},"secret":{"name":"'"$name"'","uid":"'"$uid"'"}}}'
    else
      claims='{"exp":1893456000,"sub":"system:serviceaccount:dagu:dagu-tunnel"}'
    fi
    printf 'eyJhbGciOiJub25lIn0.%s.` + tcTokenSecret + `%s' "$(printf '%s' "$claims" | b64url)" "${name:+-$name}" ;;
  "--kubeconfig "*" --request-timeout=10s auth whoami -o jsonpath={.status.userInfo.username}")
    name="$(bound_name "$2" || true)"
    want="ok"
    if [ -n "$name" ] && [ ! -e "$s/secrets/$name" ]; then want=401; fi
    if [ -e "$s/whoami-${name:-unbound}" ]; then want="$(cat "$s/whoami-${name:-unbound}")"; fi
    case "$want" in
      ok) printf 'system:serviceaccount:dagu:dagu-tunnel' ;;
      401) echo "error: You must be logged in to the server (Unauthorized)" >&2; exit 1 ;;
      403) echo 'Error from server (Forbidden): selfsubjectreviews.authentication.k8s.io is forbidden: User "x" cannot create resource' >&2; exit 1 ;;
      network) echo "error: Unable to connect to the server: dial tcp 127.0.0.1:26443: connect: connection refused" >&2; exit 1 ;;
      timeout) echo "error: Unable to connect to the server: net/http: request canceled (Client.Timeout exceeded while awaiting headers)" >&2; exit 1 ;;
    esac ;;
  "--context $ctx -n dagu get secret "*" --ignore-not-found -o jsonpath={.metadata.uid}")
    name="$(printf '%s' "$a" | cut -d' ' -f7)"
    if [ -e "$s/secrets/$name" ]; then cat "$s/secrets/$name"; fi ;;
  "--context $ctx delete --raw /api/v1/namespaces/dagu/secrets/"*" -f "*)
    # A delete with DeleteOptions preconditions: it removes the Secret only when its UID
    # is the precondition's, as the API server does (409 Conflict otherwise).
    [ ! -e "$s/fail-delete" ] || { echo "error: delete failed" >&2; exit 1; }
    name="${5##*/}"
    want="$(sed -n 's/.*"preconditions":{"uid":"\([^"]*\)"}.*/\1/p' "$7")"
    printf '%s %s\n' "$name" "$want" >>"$s/raw-deletes"
    [ -n "$want" ] || { echo "fake kubectl: delete without a UID precondition" >&2; exit 98; }
    [ -e "$s/secrets/$name" ] || { echo "Error from server (NotFound)" >&2; exit 1; }
    [ "$(cat "$s/secrets/$name")" = "$want" ] || { echo "Error from server (Conflict): Precondition failed: UID in precondition: $want" >&2; exit 1; }
    rm -f "$s/secrets/$name" ;;
  "--kubeconfig "*" -n dagu auth can-i create pods --subresource=portforward") echo yes ;;
  "--kubeconfig "*" -n dagu auth can-i get secrets")
    case "$(cat "$s/can-i-secrets")" in
      yes) echo yes ;;
      no) echo no; exit 1 ;;
      *) echo "error: the server is currently unable to handle the request" >&2; exit 1 ;;
    esac ;;
  "--kubeconfig "*" -n dagu get svc/dagu -o name") echo service/dagu ;;
  *) echo "fake kubectl: unexpected: $a" >&2; exit 99 ;;
esac
`
	require.NoError(t, os.WriteFile(filepath.Join(r.bin, "kubectl"), []byte(script), 0o700))
	// The clone's origin is a local repository; git is the real one except for the
	// one question a test cannot put to GitHub, where origin fetches from, which is
	// answered from get-url (or passed to git when real-get-url exists). mv and cp
	// are the real ones unless fail-mv-expires or fail-cp-restore exists.
	realGit, err := exec.LookPath("git")
	require.NoError(t, err)
	realMv, err := exec.LookPath("mv")
	require.NoError(t, err)
	realCp, err := exec.LookPath("cp")
	require.NoError(t, err)
	realDate, err := exec.LookPath("date")
	require.NoError(t, err)
	realOd, err := exec.LookPath("od")
	require.NoError(t, err)
	wrappers := map[string]string{
		// The run's UTC stamp is date-stamp when that exists, so a test can run the
		// script twice in one second.
		// The binding name's random part is rand when that exists.
		"od": `#!/usr/bin/env bash
if [ "$*" = "-An -N4 -tx1 /dev/urandom" ] && [ -e "$FAKE_KUBECTL_STATE/rand" ]; then cat "$FAKE_KUBECTL_STATE/rand"; exit 0; fi
exec ` + realOd + ` "$@"
`,
		"date": `#!/usr/bin/env bash
if [ "$*" = "-u +%Y%m%dT%H%M%SZ" ] && [ -e "$FAKE_KUBECTL_STATE/date-stamp" ]; then cat "$FAKE_KUBECTL_STATE/date-stamp"; exit 0; fi
exec ` + realDate + ` "$@"
`,
		"git": `#!/usr/bin/env bash
s="$FAKE_KUBECTL_STATE"
if [ "${1:-}" = -C ] && [ -d "${2:-}/.git" ] && [ "${3:-} ${4:-} ${5:-}" = "ls-remote --get-url origin" ] && [ ! -e "$s/real-get-url" ]; then
  cat "$s/get-url"; echo; exit 0
fi
# A fetch from the real repository's URL is served by the local remote, and a fetch
# from any other URL is refused here, so no test reaches the network (the test
# environment also allows git the file transport only). Each fetch's argv is recorded.
if [ "${3:-}" = fetch ]; then
  printf '%s\n' "$*" >>"$s/git-fetch-calls"
  args=() after=0
  for a in "$@"; do
    if [ "$after" = 1 ] && [ "${a#+}" = "$a" ]; then
      case "$a" in
        "` + tcOrigin + `") a="$(cat "$s/remote-path")" ;;
        /*) ;;
        *) echo "fake git: unexpected fetch destination: $a" >&2; exit 97 ;;
      esac
    fi
    [ "$a" != -- ] || after=1
    args+=("$a")
  done
  set -- "${args[@]}"
fi
exec ` + realGit + ` "$@"
`,
		"mv": `#!/usr/bin/env bash
# Only the swap's own moves (from the candidate) fail; a restore's move does not.
for last; do :; done
case "$*" in *.restore.*) exec ` + realMv + ` "$@" ;; esac
case "$last" in
  *kubeconfig.expires) [ ! -e "$FAKE_KUBECTL_STATE/fail-mv-expires" ] || { echo "mv: injected failure" >&2; exit 1; } ;;
  */kubeconfig) [ ! -e "$FAKE_KUBECTL_STATE/fail-mv-kubeconfig" ] || { echo "mv: injected failure" >&2; exit 1; } ;;
esac
exec ` + realMv + ` "$@"
`,
		"cp": `#!/usr/bin/env bash
for last; do :; done
case "$last" in *.restore.*) [ ! -e "$FAKE_KUBECTL_STATE/fail-cp-restore" ] || { echo "cp: injected failure" >&2; exit 1; } ;; esac
exec ` + realCp + ` "$@"
`,
	}
	for name, body := range wrappers {
		require.NoError(t, os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o700))
	}
	return r
}

func (r tcRig) set(t *testing.T, name, value string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(filepath.Join(r.dir, name)), 0o700))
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
	// The CA's bytes, not kubectl's DATA+OMITTED placeholder.
	assert.Contains(t, string(b), `"certificate-authority-data": "Q0EtREFUQQ=="`)
	assert.Contains(t, string(b), tcTokenSecret)
	st, err := os.Stat(r.kubeconfig())
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o600), st.Mode().Perm())
	exp, err := os.ReadFile(r.kubeconfig() + ".expires")
	require.NoError(t, err)
	assert.Equal(t, "1893456000\n", string(exp))
	// The context came from the contract, not from a name in this kit.
	assert.Contains(t, r.calls(t), "--context txe-staging -n dagu create token dagu-tunnel")
	// The one fetch went to the verified URL, into the run's own ref, writing no
	// FETCH_HEAD and fetching no submodule.
	fetches, err := os.ReadFile(filepath.Join(r.dir, "git-fetch-calls"))
	require.NoError(t, err)
	assert.Regexp(t, `^-C \S+ fetch --quiet --no-tags --no-write-fetch-head --no-recurse-submodules -- `+
		regexp.QuoteMeta(tcOrigin)+` \+refs/heads/main:refs/txe-dagu/staging-binding/\d+\n$`, string(fetches))
}

// The clone's origin/main is fetched before it is read: a clone whose ref still holds
// the previous binding is brought up to the remote's, and a fetch that fails refuses.
func TestTunnelCredentialFetchesTheContract(t *testing.T) {
	r := newTCRig(t)
	r.tcCommit(t, tcContract(tcOtherUID))
	// The clone's own fetch writes origin/main, origin/HEAD and a FETCH_HEAD.
	tcGit(t, r.env, r.clone, "fetch", "-q", "origin", "+refs/heads/main:refs/remotes/origin/main")
	tcGit(t, r.env, r.clone, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	r.tcCommit(t, tcContract(tcContractUID)) // the move, after the clone last fetched
	refsBefore := tcRefs(t, r.clone)
	require.Contains(t, refsBefore, "refs/remotes/origin/main")
	fetchHead := filepath.Join(r.clone, ".git", "FETCH_HEAD")
	fhBefore, err := os.ReadFile(fetchHead)
	require.NoError(t, err)
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	assert.Contains(t, out, tcContractUID)
	// The run read the remote's new main without moving any ref of the clone:
	// every ref and symbolic ref still names what it did (origin/main the commit the
	// clone last fetched), the run's own ref is gone, and FETCH_HEAD is byte for byte
	// the clone's own.
	assert.Equal(t, refsBefore, tcRefs(t, r.clone))
	fhAfter, err := os.ReadFile(fetchHead)
	require.NoError(t, err)
	assert.Equal(t, string(fhBefore), string(fhAfter))

	// A remote that cannot be read is a refusal, never the clone's old ref.
	require.NoError(t, os.RemoveAll(r.remote))
	out, err = r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "staging binding refused: git fetch")
}

// The fetch itself failing is also a refusal: the remote answers ls-remote, but the
// fetch is refused (here by a fetch-only failure the fake git injects).
func TestTunnelCredentialRefusesAFailedFetch(t *testing.T) {
	r := newTCRig(t)
	fake := filepath.Join(r.bin, "git")
	b, err := os.ReadFile(fake)
	require.NoError(t, err)
	edited := strings.Replace(string(b), "exec ", `[ "${3:-}" != fetch ] || { echo "fatal: injected fetch failure" >&2; exit 128; }
exec `, 1)
	require.NotEqual(t, string(b), edited)
	require.NoError(t, os.WriteFile(fake, []byte(edited), 0o700))
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "staging binding refused: git fetch")
	assert.Empty(t, r.calls(t))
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
			prep: func(t *testing.T, r tcRig) { r.set(t, "get-url", "https://github.com/someone/txe.git") },
			want: "origin fetches from 'https://github.com/someone/txe.git', not github.com/txehq/txe",
		},
		// The spelling is txehq/txe, but git's own answer, after the rewrite, is another
		// repository: the URL checked is the one fetched from.
		"origin rewritten by insteadOf": {
			prep: func(t *testing.T, r tcRig) {
				r.set(t, "real-get-url", "")
				tcGit(t, r.env, r.clone, "remote", "set-url", "origin", tcOrigin)
				tcGit(t, r.env, r.clone, "config", "url."+r.remote+".insteadOf", tcOrigin)
			},
			want: "not github.com/txehq/txe",
		},
		// A chain: the first rewrite yields the permitted URL, which a second rule
		// would rewrite again at fetch time, to a mirror.
		"a verified URL rewritten again": {
			prep: func(t *testing.T, r tcRig) {
				r.set(t, "real-get-url", "")
				tcGit(t, r.env, r.clone, "remote", "set-url", "origin", "txe:txehq/txe.git")
				tcGit(t, r.env, r.clone, "config", "url.https://github.com/.insteadOf", "txe:")
				tcGit(t, r.env, r.clone, "config", "url."+r.dir+"/mirror/.insteadOf", "https://github.com/")
			},
			want: "is rewritten again by url.*.insteadOf",
		},
		"identity is a block scalar": {
			prep: func(t *testing.T, r tcRig) {
				r.tcCommit(t, strings.Replace(tcContract(tcContractUID), "  identity:\n", "  identity: |\n", 1))
			},
			want: "cluster.identity carries a value",
		},
		"a quoted second cluster key": {
			prep: func(t *testing.T, r tcRig) {
				r.tcCommit(t, tcContract(tcContractUID)+"\"cluster\":\n  context: elsewhere\n")
			},
			want: "a top-level line this reader cannot place",
		},
		"cluster carries a value": {
			prep: func(t *testing.T, r tcRig) {
				r.tcCommit(t, strings.Replace(tcContract(tcContractUID), "cluster:\n", "cluster: {}\n", 1))
			},
			want: "cluster: carries a value",
		},
		"a second identity mapping": {
			prep: func(t *testing.T, r tcRig) {
				r.tcCommit(t, strings.Replace(tcContract(tcContractUID), "\nalert_routing:", "  identity:\n\nalert_routing:", 1))
			},
			want: "cluster.identity is given twice",
		},
		"a hash with no space is part of the value": {
			prep: func(t *testing.T, r tcRig) {
				r.tcCommit(t, strings.Replace(tcContract(tcContractUID), "applicable: true", "applicable: true#disabled", 1))
			},
			want: "applicable is 'true#disabled', not true",
		},
		"a deeper key in the cluster block": {
			prep: func(t *testing.T, r tcRig) {
				r.tcCommit(t, strings.Replace(tcContract(tcContractUID), "    namespace:", "      uid: "+tcOtherUID+"\n    namespace:", 1))
			},
			want: "has indent 6 in the cluster block",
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

var (
	tcUUID = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	// What makes a UUID a cluster binding: the line also names kube-system, a cluster
	// UID or a staging UID. Any other UUID, even one called a uid (a request's, an
	// object's metadata.uid, a fixture's), is not this check's business.
	tcClusterBindingTerm = regexp.MustCompile(`(?i)kube-system|cluster[ _.-]?uid|staging[ _.-]?uid`)
	// The physical contexts staging has run on, as names: not inside a longer word, and
	// not as the start of a longer hyphenated name (txe-hivelocity-tunnel.log). A
	// hyphen before the name still counts, as in a shell default ${X:-name}.
	tcPhysicalContext = regexp.MustCompile(`(^|[^A-Za-z0-9])(capso-txe-development(-oidc)?|capso-development|txe-hivelocity)($|[^A-Za-z0-9-])`)
)

// clusterBindings returns each line of content that binds a physical cluster: a UUID
// on a line that also names a cluster-UID binding, or a physical context name.
func clusterBindings(content string) []string {
	var found []string
	for line := range strings.SplitSeq(content, "\n") {
		if (tcUUID.MatchString(line) && tcClusterBindingTerm.MatchString(line)) || tcPhysicalContext.MatchString(line) {
			found = append(found, strings.TrimSpace(line))
		}
	}
	return found
}

// T7, the class check: no file of this kit binds a physical cluster, by its
// kube-system UID or by a physical context name. Which cluster staging is lives in
// txehq/txe's contract alone; the next file that copies one fails here. The tests are
// exempt: their UIDs are made up, and this check has to name the contexts it refuses.
func TestNoPhysicalClusterIsNamedInTheKit(t *testing.T) {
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
		assert.Empty(t, clusterBindings(string(b)), "%s binds a physical cluster; bind to txehq/txe config/contracts/staging.yaml instead", p)
		return nil
	}))
	// The walk saw the kit, so a broken walk cannot pass by finding nothing.
	assert.Greater(t, files, 10)
}

// The class check's own cases: what it must catch, and legitimate UUIDs it must leave.
func TestClusterBindingCheck(t *testing.T) {
	const u = "0f0e0d0c-0b0a-4908-8706-050403020100"
	for _, line := range []string{
		`TXE_DAGU_CLUSTER_UID="` + u + `"`, // the defect TXE-9007 removed
		`expected kube-system UID ` + u,
		`kubectl get ns kube-system -o jsonpath={.metadata.uid}  # ` + u,
		`STAGING_UID=` + u,
		`cluster_uid: ` + u,
		`TXE_DAGU_CONTEXT="${TXE_DAGU_CONTEXT:-capso-txe-development}"`,
		`kubectl --context capso-txe-development-oidc get ns`,
		`--context txe-hivelocity`,
		`(capso-development)`,
	} {
		assert.NotEmpty(t, clusterBindings("x\n"+line+"\ny"), "not caught: %s", line)
	}
	for _, line := range []string{
		`machine_id: ` + u,
		`request ` + u + ` failed`,
		`"id": "` + u + `"`,
		`fixture_uid_like: ` + u, // a key that merely contains uid
		`REQUEST_UID="` + u + `"`,
		`    uid: ` + u,
		`jsonpath={.metadata.uid} == ` + u,
		`txe-staging`, // the role alias is the binding's own name
		`dagu-capso-txe-development-cache`,
		`txe-hivelocity-tunnel.log`,
	} {
		assert.Empty(t, clusterBindings(line), "wrongly caught: %s", line)
	}
}

// A comment on a mapping header, or after a value, is a comment: the contract with
// such comments binds exactly as the plain one does (connector finding on #318).
func TestStagingBindingReadsHeaderComments(t *testing.T) {
	r := newTCRig(t)
	c := tcContract(tcContractUID)
	for _, edit := range [][2]string{
		{"cluster:\n", "cluster: # the staging binding\n"},
		{"  identity:\n", "  identity: # namespace and UID\n"},
		{"    applicable: true\n", "    applicable: true # always\n"},
		{"  context: txe-staging\n", "  context: txe-staging   # the role alias\n"},
	} {
		require.Contains(t, c, edit[0])
		c = strings.Replace(c, edit[0], edit[1], 1)
	}
	r.tcCommit(t, c)
	py, err := filepath.Abs("staging_binding.py")
	require.NoError(t, err)
	cmd := exec.Command("python3", "-I", py, r.clone)
	cmd.Env = r.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Run(), stderr.String())
	assert.Equal(t, []string{"txe-staging", tcContractUID, "kube-system"}, strings.Split(stdout.String(), "\t")[:3])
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
	// The commit is the one the fetch brought from the remote's main, and the ref this
	// run fetched it into is gone again.
	head, err := exec.Command("git", "-C", r.remote, "rev-parse", "HEAD").Output()
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSpace(string(head)), f[3])
	refs, err := exec.Command("git", "-C", r.clone, "for-each-ref", "refs/txe-dagu").Output()
	require.NoError(t, err)
	assert.Empty(t, strings.TrimSpace(string(refs)))
}

// The first move failing is a rename that did not happen: nothing is replaced and the
// backups are not left behind.
func TestTunnelCredentialFailedFirstMoveReplacesNothing(t *testing.T) {
	r := newTCRig(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	require.NoError(t, os.WriteFile(r.kubeconfig(), []byte("old"), 0o600))
	require.NoError(t, os.WriteFile(r.kubeconfig()+".expires", []byte("1700000000\n"), 0o600))
	r.set(t, "fail-mv-kubeconfig", "")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "could not replace "+r.kubeconfig()+"; nothing replaced")
	assert.NotContains(t, out, "the swap did not complete")
	assert.ElementsMatch(t, []string{"kubeconfig", "kubeconfig.expires"}, r.tunnelFiles(t))
	cfg, err := os.ReadFile(r.kubeconfig())
	require.NoError(t, err)
	assert.Equal(t, "old", string(cfg))
}

// A read that prints a passing answer but fails is a refusal, not a pass: each pre-mint
// read of the operator's context, with a matching UID or a ready endpoint on its
// stdout, exits 1, and no token is asked for.
func TestTunnelCredentialRefusesAFailedRead(t *testing.T) {
	for read, want := range map[string]string{
		"server": "is not in your kubeconfig",
		"ca":     "could not read context txe-staging's CA",
		"uid":    "could not read kube-system's UID",
		"ready":  "could not read svc/dagu's endpoints",
	} {
		t.Run(read, func(t *testing.T) {
			r := newTCRig(t)
			r.set(t, "fail-"+read, "")
			out, err := r.run(t, nil, "--expect-server", tcServer)
			require.Error(t, err)
			assert.Contains(t, out, want)
			assert.NotContains(t, r.calls(t), "create token")
			assert.Empty(t, r.tunnelFiles(t))
		})
	}
}

// The Secrets check counts only kubectl's exact "no": a "yes" and a check that failed
// are both refusals, and nothing is replaced.
func TestTunnelCredentialSecretsCheckFailsClosed(t *testing.T) {
	for answer, want := range map[string]string{
		"yes":   "can read Secrets",
		"error": "could not check whether the new credential can read Secrets",
	} {
		t.Run(answer, func(t *testing.T) {
			r := newTCRig(t)
			r.set(t, "can-i-secrets", answer)
			out, err := r.run(t, nil, "--expect-server", tcServer)
			require.Error(t, err)
			assert.Contains(t, out, want)
			assert.Empty(t, r.tunnelFiles(t), "only the empty tunnel directory may be left")
		})
	}
}

// One renewal at a time: a held lock refuses before any token is asked for, and is
// not removed by the run it refused.
func TestTunnelCredentialRefusesWhileAnotherRunHoldsTheLock(t *testing.T) {
	r := newTCRig(t)
	lock := filepath.Join(filepath.Dir(r.kubeconfig()), "renew.lock")
	require.NoError(t, os.MkdirAll(lock, 0o700))
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "another tunnel-credential.sh run holds "+lock)
	assert.NotContains(t, r.calls(t), "create token")
	assert.DirExists(t, lock)

	// A run that took the lock gives it back, on success and on failure.
	require.NoError(t, os.Remove(lock))
	out, err = r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	assert.NoDirExists(t, lock)
	r.set(t, "can-i-secrets", "yes")
	_, err = r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.NoDirExists(t, lock)
}

// An expiry file left without its kubeconfig is still backed up before it is replaced,
// and the rollback restores it and removes the new kubeconfig.
func TestTunnelCredentialBacksUpALoneExpiry(t *testing.T) {
	r := newTCRig(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	require.NoError(t, os.WriteFile(r.kubeconfig()+".expires", []byte("1700000000\n"), 0o600))
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	ebaks, err := filepath.Glob(r.kubeconfig() + ".expires.bak-*")
	require.NoError(t, err)
	require.Len(t, ebaks, 1)
	m := regexp.MustCompile(`(?m)^rollback (.+)$`).FindStringSubmatch(out)
	require.NotNil(t, m, out)
	cmd := exec.Command("bash", "-c", m[1])
	cmd.Env = r.env
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, string(b))
	assert.NoFileExists(t, r.kubeconfig())
	exp, err := os.ReadFile(r.kubeconfig() + ".expires")
	require.NoError(t, err)
	assert.Equal(t, "1700000000\n", string(exp))
}

// The expiry cannot follow the new kubeconfig: the previous kubeconfig is put back,
// the previous expiry was never touched, and the backups are kept.
func TestTunnelCredentialFailedSwapPutsThePreviousBack(t *testing.T) {
	r := newTCRig(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	require.NoError(t, os.WriteFile(r.kubeconfig(), []byte("old"), 0o600))
	require.NoError(t, os.WriteFile(r.kubeconfig()+".expires", []byte("1700000000\n"), 0o600))
	r.set(t, "fail-mv-expires", "")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "could not write "+r.kubeconfig()+".expires")
	assert.Contains(t, out, "the swap did not complete; the previous files are back in place; the backups are kept")
	cfg, err := os.ReadFile(r.kubeconfig())
	require.NoError(t, err)
	assert.Equal(t, "old", string(cfg))
	exp, err := os.ReadFile(r.kubeconfig() + ".expires")
	require.NoError(t, err)
	assert.Equal(t, "1700000000\n", string(exp))
	baks, _ := filepath.Glob(r.kubeconfig() + "*.bak-*")
	assert.Len(t, baks, 2)
}

// On a first renewal (nothing there before) a swap that cannot finish leaves nothing:
// the new kubeconfig does not stay without its expiry.
func TestTunnelCredentialFailedFirstSwapLeavesNothing(t *testing.T) {
	r := newTCRig(t)
	r.set(t, "fail-mv-expires", "")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "the previous files are back in place")
	assert.Empty(t, r.tunnelFiles(t))
}

// The expiry cannot follow and the previous kubeconfig cannot be put back either: the
// backups stay, holding the old bytes, and the message names the command that restores
// them, with no credential in it.
func TestTunnelCredentialFailedRestoreKeepsTheBackups(t *testing.T) {
	r := newTCRig(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	oldCfg := `{"old":"OLD-TOKEN-NEVER-PRINTED"}`
	require.NoError(t, os.WriteFile(r.kubeconfig(), []byte(oldCfg), 0o600))
	require.NoError(t, os.WriteFile(r.kubeconfig()+".expires", []byte("1700000000\n"), 0o600))
	r.set(t, "fail-mv-expires", "")
	r.set(t, "fail-cp-restore", "")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "could not put the previous files back; the backups are kept; restore by hand: mv -f ")
	assert.NotContains(t, out, "OLD-TOKEN-NEVER-PRINTED")
	assert.NotContains(t, out, tcTokenSecret)
	baks, err := filepath.Glob(r.kubeconfig() + ".bak-*")
	require.NoError(t, err)
	require.Len(t, baks, 1)
	b, err := os.ReadFile(baks[0])
	require.NoError(t, err)
	assert.Equal(t, oldCfg, string(b))
	assert.Contains(t, out, baks[0])
	restores, _ := filepath.Glob(r.kubeconfig() + ".restore.*")
	assert.Empty(t, restores)
}

// tcClaims decodes the claims of the token in the kubeconfig at path.
func tcClaims(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	require.NoError(t, err)
	var cfg struct {
		Users []struct {
			User struct {
				Token string `json:"token"`
			} `json:"user"`
		} `json:"users"`
	}
	require.NoError(t, json.Unmarshal(b, &cfg))
	require.Len(t, cfg.Users, 1)
	parts := strings.Split(cfg.Users[0].User.Token, ".")
	require.Len(t, parts, 3)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var claims map[string]any
	require.NoError(t, json.Unmarshal(payload, &claims))
	return claims
}

// tcBoundName is the name of the Secret the kubeconfig's token is bound to, or "" when
// it is bound to none.
func tcBoundName(t *testing.T, path string) string {
	t.Helper()
	k8s, _ := tcClaims(t, path)["kubernetes.io"].(map[string]any)
	sec, _ := k8s["secret"].(map[string]any)
	name, _ := sec["name"].(string)
	return name
}

// tcSecrets lists the binding Secrets the fake API server holds.
func (r tcRig) tcSecrets(t *testing.T) []string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(r.dir, "secrets"))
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

// TXE-9528: the token is minted BOUND to an owned object, an empty Secret this run
// creates, so deleting that Secret revokes exactly this token. On main the script asks
// for a plain TokenRequest, which only recreating the ServiceAccount can revoke
// (TXE-9524), and this test fails.
func TestTunnelCredentialMintsABoundToken(t *testing.T) {
	r := newTCRig(t)
	r.set(t, "date-stamp", "20261202T134000Z")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	const name = "dagu-tunnel-binding-20261202t134000z-a1b2c3d4"

	calls := r.calls(t)
	assert.Contains(t, calls, "--context txe-staging -n dagu create token dagu-tunnel --duration 336h "+
		"--bound-object-kind Secret --bound-object-name "+name+" --bound-object-uid uid-"+name+"\n")
	// The binding Secret is created before the token is asked for.
	assert.Less(t, strings.Index(calls, "create -f -"), strings.Index(calls, "create token"))

	k8s, _ := tcClaims(t, r.kubeconfig())["kubernetes.io"].(map[string]any)
	assert.Equal(t, map[string]any{"name": name, "uid": "uid-" + name}, k8s["secret"], "the token is not bound to the run's Secret")
	assert.Equal(t, []string{name}, r.tcSecrets(t))

	// The binding object is an empty Opaque Secret in dagu, labelled as this script's.
	m, err := os.ReadFile(filepath.Join(r.dir, "manifest-"+name))
	require.NoError(t, err)
	var sec map[string]any
	require.NoError(t, json.Unmarshal(m, &sec))
	assert.Equal(t, "Secret", sec["kind"])
	assert.Equal(t, "Opaque", sec["type"])
	assert.NotContains(t, sec, "data")
	assert.NotContains(t, sec, "stringData")
	meta := sec["metadata"].(map[string]any)
	assert.Equal(t, "dagu", meta["namespace"])
	assert.Equal(t, "true", meta["labels"].(map[string]any)["txe.dev/dagu-tunnel-binding"])

	assert.Contains(t, out, "binding  Secret dagu/"+name+", UID uid-"+name)
	assert.NotContains(t, out, tcTokenSecret)
}

// A token whose claims do not name this run's Secret, by name, UID or namespace, or
// name none at all, is refused before anything is written, and the run deletes the
// binding Secret it made.
func TestTunnelCredentialRefusesATokenNotBoundToItsSecret(t *testing.T) {
	const name = "dagu-tunnel-binding-20261202t134000z-a1b2c3d4"
	for label, claims := range map[string]string{
		"unbound":         `{"exp":1893456000,"sub":"system:serviceaccount:dagu:dagu-tunnel"}`,
		"other secret":    `{"exp":1893456000,"kubernetes.io":{"namespace":"dagu","secret":{"name":"other","uid":"uid-` + name + `"}}}`,
		"other uid":       `{"exp":1893456000,"kubernetes.io":{"namespace":"dagu","secret":{"name":"` + name + `","uid":"uid-other"}}}`,
		"other namespace": `{"exp":1893456000,"kubernetes.io":{"namespace":"kube-system","secret":{"name":"` + name + `","uid":"uid-` + name + `"}}}`,
	} {
		t.Run(label, func(t *testing.T) {
			r := newTCRig(t)
			r.set(t, "date-stamp", "20261202T134000Z")
			r.set(t, "token-claims", claims)
			out, err := r.run(t, nil, "--expect-server", tcServer)
			require.Error(t, err)
			assert.Contains(t, out, "not bound to Secret dagu/"+name)
			assert.Contains(t, out, "deleted this run's binding Secret dagu/"+name)
			assert.Empty(t, r.tcSecrets(t))
			assert.Empty(t, r.tunnelFiles(t), "only the empty tunnel directory may be left")
			assert.NotContains(t, out, tcTokenSecret)
		})
	}
}

// Any refusal after the binding Secret exists deletes it; a binding Secret that cannot
// be created stops the run before a token is asked for.
func TestTunnelCredentialRefusalDeletesItsBinding(t *testing.T) {
	r := newTCRig(t)
	r.set(t, "can-i-secrets", "yes")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "deleted this run's binding Secret")
	assert.Empty(t, r.tcSecrets(t))

	r = newTCRig(t)
	r.set(t, "fail-binding-create", "")
	out, err = r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "could not create the binding Secret")
	assert.NotContains(t, r.calls(t), "create token")
	assert.Empty(t, r.tunnelFiles(t))
}

// The binding Secrets of tcRotate's first and second runs.
const (
	tcFirstBinding  = "dagu-tunnel-binding-20261202t134000z-a1b2c3d4"
	tcSecondBinding = "dagu-tunnel-binding-20261202t134100z-a1b2c3d4"
)

// tcRotate mints a first credential (stamp 1), then rotates it (stamp 2), with extra
// arguments and environment on the second run.
func tcRotate(t *testing.T, r tcRig, env []string, args ...string) (string, error) {
	t.Helper()
	r.set(t, "date-stamp", "20261202T134000Z")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	r.set(t, "date-stamp", "20261202T134100Z")
	return r.run(t, append([]string{"TXE_DAGU_REVOKE_WAIT=0"}, env...), append([]string{"--expect-server", tcServer}, args...)...)
}

// Rotation: the new token is minted, proved and swapped in, and only then is the
// previous token revoked by deleting its binding Secret. The proof is that the previous
// token answered before the delete and gets 401 after it, while the new one answers.
func TestTunnelCredentialRotationRevokesThePreviousToken(t *testing.T) {
	r := newTCRig(t)
	out, err := tcRotate(t, r, nil)
	require.NoError(t, err, out)
	first, second := tcFirstBinding, tcSecondBinding
	assert.Equal(t, []string{second}, r.tcSecrets(t))
	assert.Equal(t, second, tcBoundName(t, r.kubeconfig()))
	assert.Contains(t, out, "revoke   deleted Secret dagu/"+first+" (UID uid-"+first+")")
	assert.Contains(t, out, "proof    previous token: ok before the delete, 401 Unauthorized after; new token: authenticated and can port-forward")
	assert.NotContains(t, out, "\nrollback ")
	assert.NotContains(t, out, tcTokenSecret)

	// The order: swap, then delete, then the 401 proof against the backup.
	calls := r.calls(t)
	del := strings.Index(calls, "delete --raw /api/v1/namespaces/dagu/secrets/"+first+" ")
	require.GreaterOrEqual(t, del, 0, calls)
	assert.Less(t, strings.LastIndex(calls, "create token"), del)
	assert.Greater(t, strings.LastIndex(calls, "auth whoami"), del)
	baks, _ := filepath.Glob(r.kubeconfig() + ".bak-*")
	require.Len(t, baks, 1)
	assert.Contains(t, calls, "--kubeconfig "+baks[0]+" --request-timeout=10s auth whoami")
}

// Only a 401 proves revocation. A previous token the API server still accepts, or
// answers with 403, a network failure or a timeout, is reported as NOT proven (exit 3),
// with the new credential in place.
func TestTunnelCredentialRevocationProofNeeds401(t *testing.T) {
	for _, answer := range []string{"ok", "403", "network", "timeout"} {
		t.Run(answer, func(t *testing.T) {
			r := newTCRig(t)
			r.set(t, "date-stamp", "20261202T134000Z")
			out, err := r.run(t, nil, "--expect-server", tcServer)
			require.NoError(t, err, out)
			first := "dagu-tunnel-binding-20261202t134000z-a1b2c3d4"
			// The previous token answers before the delete, then the given way after it.
			fake := filepath.Join(r.bin, "kubectl")
			b, err := os.ReadFile(fake)
			require.NoError(t, err)
			edited := strings.Replace(string(b), `if [ -e "$s/whoami-${name:-unbound}" ]`,
				`if [ "$name" = `+first+` ] && [ ! -e "$s/secrets/$name" ]; then want=`+answer+`; fi
    if [ -e "$s/whoami-${name:-unbound}" ]`, 1)
			require.NotEqual(t, string(b), edited)
			require.NoError(t, os.WriteFile(fake, []byte(edited), 0o700))
			r.set(t, "date-stamp", "20261202T134100Z")
			out, err = r.run(t, []string{"TXE_DAGU_REVOKE_WAIT=0"}, "--expect-server", tcServer)
			var ee *exec.ExitError
			require.ErrorAs(t, err, &ee, out)
			assert.Equal(t, 3, ee.ExitCode(), out)
			assert.Contains(t, out, "revocation is NOT proven: the API server answered it with "+
				map[string]string{"ok": "ok", "403": "forbidden", "network": "network", "timeout": "timeout"}[answer]+", not 401 Unauthorized")
			assert.Equal(t, "dagu-tunnel-binding-20261202t134100z-a1b2c3d4",
				tcBoundName(t, r.kubeconfig()))
		})
	}
}

// A previous token that was already refused before the delete is said to be, since its
// 401 afterwards cannot show that the delete revoked it.
func TestTunnelCredentialRevocationNeedsALiveBaseline(t *testing.T) {
	r := newTCRig(t)
	r.set(t, "whoami-dagu-tunnel-binding-20261202t134000z-a1b2c3d4", "401")
	out, err := tcRotate(t, r, nil)
	require.NoError(t, err, out)
	assert.Contains(t, out, "previous token was already refused before revocation (unauthorized)")
	assert.Contains(t, out, "proof    previous token: unauthorized before the delete")
}

// --keep-previous leaves the previous token valid and prints the command that revokes it.
func TestTunnelCredentialKeepPrevious(t *testing.T) {
	r := newTCRig(t)
	out, err := tcRotate(t, r, nil, "--keep-previous")
	require.NoError(t, err, out)
	first, second := tcFirstBinding, tcSecondBinding
	assert.ElementsMatch(t, []string{first, second}, r.tcSecrets(t))
	assert.NotContains(t, r.calls(t), "delete --raw")
	assert.Contains(t, out, "revoke it with: kubectl --context txe-staging -n dagu delete secret "+first)
	assert.Regexp(t, `(?m)^rollback mv -f `, out)
}

// A binding Secret whose UID is not the one in the previous token's claims binds
// another token: it is not deleted, and the run exits 3 with the new credential in place.
func TestTunnelCredentialRevocationChecksTheBindingUID(t *testing.T) {
	r := newTCRig(t)
	r.set(t, "date-stamp", "20261202T134000Z")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	first := "dagu-tunnel-binding-20261202t134000z-a1b2c3d4"
	r.set(t, filepath.Join("secrets", first), "uid-recreated")
	r.set(t, "date-stamp", "20261202T134100Z")
	out, err = r.run(t, []string{"TXE_DAGU_REVOKE_WAIT=0"}, "--expect-server", tcServer)
	var ee *exec.ExitError
	require.ErrorAs(t, err, &ee, out)
	assert.Equal(t, 3, ee.ExitCode(), out)
	assert.Contains(t, out, "has UID uid-recreated, not the previous token's uid-"+first)
	assert.Contains(t, r.tcSecrets(t), first)
	assert.NotContains(t, r.calls(t), "delete --raw /api/v1/namespaces/dagu/secrets/"+first+" ")
}

// A previous token with no binding object (minted before TXE-9528) cannot be revoked
// by this script: it is left alone, said so, and the rollback is printed.
func TestTunnelCredentialLeavesAnUnboundPreviousToken(t *testing.T) {
	r := newTCRig(t)
	r.set(t, "date-stamp", "20261202T134000Z")
	// The script refuses to mint an unbound token now, so the legacy one is written by hand.
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"exp":1893456000}`))
	legacy := `{"clusters":[{"name":"txe-dagu","cluster":{"server": "` + tcServer + `"}}],"users":[{"name":"dagu-tunnel","user":{"token":"eyJhbGciOiJub25lIn0.` + payload + `.LEGACY-NEVER-PRINTED"}}]}`
	require.NoError(t, os.MkdirAll(filepath.Dir(r.kubeconfig()), 0o700))
	require.NoError(t, os.WriteFile(r.kubeconfig(), []byte(legacy), 0o600))
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	assert.Contains(t, out, "previous token has no binding object (minted before TXE-9528)")
	assert.NotContains(t, r.calls(t), "delete --raw")
	assert.NotContains(t, out, "LEGACY-NEVER-PRINTED")
	assert.Regexp(t, `(?m)^rollback mv -f `, out)
}

// TXE-9528 review (PR 331, P1): the renewal lock is per machine, so another machine may
// hold a Secret of the same name. A create that fails because the name exists deletes
// nothing, and every delete carries the UID this run was given as a precondition.
func TestTunnelCredentialNeverDeletesASecretItDidNotCreate(t *testing.T) {
	const name = "dagu-tunnel-binding-20261202t134000z-a1b2c3d4"
	r := newTCRig(t)
	r.set(t, "date-stamp", "20261202T134000Z")
	r.set(t, filepath.Join("secrets", name), "uid-other-machine")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "could not create the binding Secret dagu/"+name)
	assert.Contains(t, out, "AlreadyExists")
	assert.NotContains(t, r.calls(t), "delete --raw")
	b, err := os.ReadFile(filepath.Join(r.dir, "secrets", name))
	require.NoError(t, err)
	assert.Equal(t, "uid-other-machine", string(b))

	// A create kubectl reports as failed after the API server accepted it leaves no UID:
	// the run deletes nothing and names the Secret.
	r = newTCRig(t)
	r.set(t, "date-stamp", "20261202T134000Z")
	r.set(t, "fail-binding-create-after", "")
	out, err = r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "this run has no UID for Secret dagu/"+name+", so it deleted nothing")
	assert.NotContains(t, r.calls(t), "delete --raw")
	assert.Equal(t, []string{name}, r.tcSecrets(t))

	// A refused candidate deletes its own Secret by its UID.
	r = newTCRig(t)
	r.set(t, "date-stamp", "20261202T134000Z")
	r.set(t, "can-i-secrets", "yes")
	out, err = r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.Contains(t, out, "deleted this run's binding Secret dagu/"+name+" (UID uid-"+name+")")
	d, err := os.ReadFile(filepath.Join(r.dir, "raw-deletes"))
	require.NoError(t, err)
	assert.Equal(t, name+" uid-"+name+"\n", string(d))
}

// Two runs in the same second get different binding names from the random part.
func TestTunnelCredentialBindingNameIsRandom(t *testing.T) {
	r := newTCRig(t)
	require.NoError(t, os.Remove(filepath.Join(r.dir, "rand")))
	r.set(t, "date-stamp", "20261202T134000Z")
	out, err := r.run(t, nil, "--expect-server", tcServer)
	require.NoError(t, err, out)
	r.set(t, "can-i-secrets", "yes")
	out, err = r.run(t, nil, "--expect-server", tcServer)
	require.Error(t, err)
	assert.NotContains(t, out, "AlreadyExists")
	names := regexp.MustCompile(`create token dagu-tunnel --duration 336h --bound-object-kind Secret --bound-object-name (dagu-tunnel-binding-20261202t134000z-[0-9a-f]{8}) `).FindAllStringSubmatch(r.calls(t), -1)
	require.Len(t, names, 2)
	assert.NotEqual(t, names[0][1], names[1][1])
}
