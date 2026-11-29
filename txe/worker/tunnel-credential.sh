#!/usr/bin/env bash
# Write the tunnel's own kubeconfig: a short credential that can do nothing but
# port-forward to the dagu Service (TXE-3727).
#
#   txe/worker/tunnel-credential.sh --expect-server URL [--txe-repo PATH] [--duration 720h]
#
# Run it from your own shell. Which cluster that is comes from txehq/txe
# config/contracts/staging.yaml, read at main as this run fetches it into the txe clone named by
# --txe-repo or TXE_DAGU_TXE_REPO (there is no default: TXE-9007). The context is the
# contract's (a role alias each operator's kubeconfig maps to the physical cluster)
# unless TXE_DAGU_CONTEXT names another; either way the cluster must answer with the
# contract's kube-system UID. --expect-server is required and must equal that
# context's server exactly (a trailing slash aside), so the endpoint the credential
# will be written for is named by the operator, not inferred.
#
# Every check runs BEFORE any credential is minted or written, and each names whose
# identity performs it:
#   1. the contract (git, the txe clone);                         staging_binding.py
#   2. the context's server and CA, from kubeconfig metadata;      no API call
#   3. the server equals --expect-server;                          no API call
#   4. kube-system's UID equals the contract's;                    your context
#   5. svc/dagu has at least one ready endpoint, so a hub is there; your context
# Then the API server is asked for a token for ServiceAccount dagu/dagu-tunnel
# (TokenRequest, your context). That account's Role, delivered by txehq/txe
# kubernetes/dagu, grants get on services and pods and create on pods/portforward in
# namespace dagu, nothing else. The candidate is proved with its own identity (the
# tunnel ServiceAccount): it can port-forward, cannot read Secrets, and can get
# svc/dagu at that server.
#
# Why not the interactive context itself: it renews through a browser OIDC flow,
# which a launchd agent cannot complete, so the tunnel would silently stop at the
# next expiry. This token expires too; status.sh prints when, and rerunning this
# script renews it.
#
# The token is written to $TXE_DAGU_HOME/tunnel/kubeconfig (mode 0600) and is never
# printed. It is a service-issued tunnel credential and stays on this machine; no
# resource credential of yours is involved or copied anywhere. The kubeconfig and its
# .expires that it replaces are first copied, mode 0600, to kubeconfig.bak-<UTC> and
# kubeconfig.expires.bak-<UTC> beside them, each one that exists on its own; the
# script prints both paths and the command that puts them back. Any failure before the
# swap replaces nothing and leaves no backup; a failure inside it puts the previous
# kubeconfig back, and keeps the backups. One run at a time holds tunnel/renew.lock.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=txe/worker/lib.sh
. "$here/lib.sh"

duration="720h"
expect=""
repo="${TXE_DAGU_TXE_REPO:-}"
while [ $# -gt 0 ]; do
  case "$1" in
    --duration) duration="${2:-}"; shift 2 ;;
    --expect-server) expect="${2:-}"; shift 2 ;;
    --txe-repo) repo="${2:-}"; shift 2 ;;
    *) die "unknown argument: $1" ;;
  esac
done
[ -n "$expect" ] || die "--expect-server URL is required: the API server the tunnel credential is for, exactly as the context names it"

# 1. The binding: which context, and which kube-system UID it must reach.
staging_binding "$repo"
ctx="$TXE_DAGU_CONTEXT"
printf 'contract txehq/txe %s (%s): context %s, kube-system UID %s\n' \
  "$TXE_DAGU_BINDING_COMMIT" "$TXE_DAGU_BINDING_DATE" "$ctx" "$TXE_DAGU_CLUSTER_UID"

# 2. The exact context's cluster, from kubeconfig metadata (no API call). --flatten
# inlines a CA given as a file, and --raw keeps its bytes (without it kubectl prints
# DATA+OMITTED); only the server and the CA are read, never the user.
view() { kubectl config view --minify --flatten --raw --context "$ctx" -o jsonpath="$1"; }
server="$(view '{.clusters[0].cluster.server}')" || die "context $ctx is not in your kubeconfig"
ca="$(view '{.clusters[0].cluster.certificate-authority-data}')" || die "could not read context $ctx's CA"
[ -n "$server" ] || die "context $ctx has no cluster server"

# 3. The endpoint is the one the operator named.
[ "${server%/}" = "${expect%/}" ] || die "context $ctx's server is $server, not --expect-server $expect; refusing"
printf 'server   %s (context %s, equals --expect-server)\n' "$server" "$ctx"

# 4. Your context: the cluster at that server is the contract's.
uid="$(kubectl --context "$ctx" get ns kube-system -o jsonpath='{.metadata.uid}')" \
  || die "could not read kube-system's UID through context $ctx; refusing"
[ "$uid" = "$TXE_DAGU_CLUSTER_UID" ] || die "context $ctx reaches kube-system UID $uid, not the contract's $TXE_DAGU_CLUSTER_UID; refusing"

# 5. Your context: a hub is there to forward to. A tunnel bound to a cluster where
# svc/dagu selects no ready pod crash-loops (TXE-9003), so no credential is made for it.
ready="$(kubectl --context "$ctx" -n "$TXE_DAGU_NAMESPACE" get endpointslices \
  -l "kubernetes.io/service-name=${TXE_DAGU_SERVICE#svc/}" \
  -o jsonpath='{range .items[*].endpoints[*]}{.conditions.ready}{"\n"}{end}')" \
  || die "could not read $TXE_DAGU_SERVICE's endpoints through context $ctx; refusing"
n_ready="$(printf '%s\n' "$ready" | grep -c '^true$' || true)"
[ "$n_ready" -ge 1 ] || die "$TXE_DAGU_SERVICE in $TXE_DAGU_NAMESPACE on context $ctx has no ready endpoint, so no hub answers there; refusing"
printf 'hub      %s has %s ready endpoint(s) (your context)\n' "$TXE_DAGU_SERVICE" "$n_ready"

umask 077
mkdir -p "$TXE_DAGU_HOME/tunnel"
out="$TXE_DAGU_HOME/tunnel/kubeconfig"
lock="$TXE_DAGU_HOME/tunnel/renew.lock"
made_bak=() cand="" locked=0 changed=0 swapped=0
# put_back FILE COPY HAD: FILE as it was before the swap: COPY's bytes when there was a
# FILE (HAD=1), or no FILE at all. The copy itself is kept.
put_back() {
  if [ "$3" = 1 ]; then
    if ! { cp -p "$2" "$1.restore.$$" && mv -f "$1.restore.$$" "$1"; }; then
      rm -f "$1.restore.$$"
      return 1
    fi
  else
    rm -f "$1"
  fi
}
cleanup() {
  local rc=$?
  set +e
  [ -z "$cand" ] || rm -f "$cand" "$cand.expires"
  # Backups made by a run that then changed nothing are copies of the live files and
  # are not left behind. Once the swap has begun they are the record of what was
  # there, and they are kept whatever happens next.
  if [ "$rc" != 0 ] && [ "$changed" = 0 ] && [ "${#made_bak[@]}" -gt 0 ]; then rm -f "${made_bak[@]}"; fi
  # A swap that began and did not finish, whether a move failed or a signal landed
  # between the two moves, is undone here, before the lock is released: both files
  # are put back as they were, so a new kubeconfig never stays beside an old expiry.
  if [ "$rc" != 0 ] && [ "$changed" = 1 ] && [ "$swapped" = 0 ]; then
    if put_back "$out" "$bak" "$had" && put_back "$out.expires" "$ebak" "$had_exp"; then
      printf 'txe-dagu: the swap did not complete; the previous files are back in place; the backups are kept\n' >&2
    else
      printf 'txe-dagu: the swap did not complete and could not put the previous files back; the backups are kept; restore by hand: %s\n' "$rollback" >&2
    fi
  fi
  [ "$locked" = 0 ] || rmdir "$lock"
  exit "$rc"
}
trap cleanup EXIT
# A signal ends the run through the same cleanup (bash runs the EXIT trap on exit).
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
# One renewal at a time: two would race for the same backup names and could pair
# one run's token with the other's expiry. mkdir is the exclusive step.
mkdir "$lock" 2>/dev/null \
  || die "another tunnel-credential.sh run holds $lock; if none is running, remove that directory and run again"
locked=1
# The new credential is written to a private candidate and checked there. Only a
# candidate that passes replaces the live kubeconfig, so a refused renewal leaves
# the tunnel on the credential it already had.
cand="$(mktemp "$out.XXXXXX")"

# Your context: the TokenRequest. The token goes straight from kubectl into the file
# through python's stdin; it is never in an argument, an environment variable or the
# terminal.
kubectl --context "$ctx" -n "$TXE_DAGU_NAMESPACE" create token "$TXE_DAGU_TUNNEL_SA" --duration "$duration" \
  | python3 -I -c '
import base64, json, os, sys
out, server, ca, ns = sys.argv[1:]
token = sys.stdin.read().strip()
if not token:
    sys.exit("txe-dagu: the API server returned no token")
claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
cluster = {"server": server}
if ca:
    cluster["certificate-authority-data"] = ca
config = {
    "apiVersion": "v1", "kind": "Config",
    "clusters": [{"name": "txe-dagu", "cluster": cluster}],
    "users": [{"name": "dagu-tunnel", "user": {"token": token}}],
    "contexts": [{"name": "txe-dagu-tunnel",
                  "context": {"cluster": "txe-dagu", "user": "dagu-tunnel", "namespace": ns}}],
    "current-context": "txe-dagu-tunnel",
}
os.chmod(out, 0o600)
with open(out, "w") as f:
    json.dump(config, f)
with open(out + ".expires", "w") as f:
    f.write(str(claims.get("exp", "")) + "\n")
' "$cand" "$server" "$ca" "$TXE_DAGU_NAMESPACE"

# The tunnel ServiceAccount's own identity: the credential does what the tunnel
# needs at that server, and no more than that.
# `auth can-i` prints yes or no; only those exact answers count, so an API error
# (which also exits non-zero) is never read as a denial.
can_i() { kubectl --kubeconfig "$cand" -n "$TXE_DAGU_NAMESPACE" auth can-i "$@" 2>/dev/null || true; }
[ "$(can_i create pods --subresource=portforward)" = yes ] \
  || die "the new credential cannot port-forward in $TXE_DAGU_NAMESPACE (or the check failed); kept the previous one"
case "$(can_i get secrets)" in
  no) ;;
  yes) die "the new credential can read Secrets; the dagu-tunnel Role is wider than intended; kept the previous one" ;;
  *) die "could not check whether the new credential can read Secrets; kept the previous one" ;;
esac
kubectl --kubeconfig "$cand" -n "$TXE_DAGU_NAMESPACE" get "$TXE_DAGU_SERVICE" -o name >/dev/null \
  || die "the new credential cannot get $TXE_DAGU_SERVICE at $server; kept the previous one"

# Back up what is replaced. A backup that cannot be made, or that differs from the
# file it copies, stops the run before anything is replaced.
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
bak="$out.bak-$stamp"
ebak="$out.expires.bak-$stamp"
backup() { # backup FILE COPY
  if [ -e "$2" ] || [ -L "$2" ]; then die "backup $2 already exists; nothing replaced"; fi
  made_bak+=("$2")
  if ! { cp -p "$1" "$2" && chmod 600 "$2" && cmp -s "$1" "$2"; }; then
    die "could not back up $1 to $2; nothing replaced"
  fi
}
# Each file that is there (a dangling link included) is backed up on its own.
had=0 had_exp=0 old_server=""
if [ -e "$out" ] || [ -L "$out" ]; then
  had=1
  old_server="$(kubectl config view --kubeconfig "$out" -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)"
  backup "$out" "$bak"
fi
if [ -e "$out.expires" ] || [ -L "$out.expires" ]; then had_exp=1; backup "$out.expires" "$ebak"; fi

# The command that puts back what was there, printed on success and on any failure
# after a live file changed. It names paths only, never a credential.
rollback=""
if [ "$had" = 1 ]; then rollback="mv -f $(shell_word "$bak") $(shell_word "$out")"; else rollback="rm -f $(shell_word "$out")"; fi
if [ "$had_exp" = 1 ]; then
  rollback="$rollback && mv -f $(shell_word "$ebak") $(shell_word "$out.expires")"
else
  rollback="$rollback && rm -f $(shell_word "$out.expires")"
fi

# The swap. changed is set BEFORE the first move and swapped only after the second,
# so a failure or a signal anywhere between them leaves cleanup to put both files back
# from the backups (put_back); a run never ends with a new kubeconfig beside an old
# expiry. A first move that fails is a rename that did not happen: nothing changed.
changed=1
if ! mv -f "$cand" "$out"; then changed=0; die "could not replace $out; nothing replaced"; fi
mv -f "$cand.expires" "$out.expires" || die "could not write $out.expires"
swapped=1

printf 'wrote    %s (expires %s), server %s\n' "$out" \
  "$(date -r "$(cat "$out.expires")" -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)" "$server"
if [ "$had" = 1 ]; then
  printf 'backup   %s (server %s)\n' "$bak" "${old_server:-unknown}"
else
  printf 'backup   none of the kubeconfig: there was none before\n'
fi
if [ "$had_exp" = 1 ]; then printf 'backup   %s\n' "$ebak"; fi
printf 'rollback %s\n' "$rollback"
