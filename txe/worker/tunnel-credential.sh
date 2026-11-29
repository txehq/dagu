#!/usr/bin/env bash
# Write the tunnel's own kubeconfig: a short credential that can do nothing but
# port-forward to the dagu Service (TXE-3727).
#
#   txe/worker/tunnel-credential.sh --expect-server URL [--txe-repo PATH] [--duration 720h]
#
# Run it from your own shell. Which cluster that is comes from txehq/txe
# config/contracts/staging.yaml, read at origin/main of the txe clone named by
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
# kubeconfig.expires.bak-<UTC> beside them; the script prints both paths and the
# commands that put them back. Any failure before the swap replaces nothing; a failure
# inside it puts the previous kubeconfig back.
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
# inlines a CA given as a file; only the server and the CA are read, never the user.
view() { kubectl config view --minify --flatten --context "$ctx" -o jsonpath="$1"; }
server="$(view '{.clusters[0].cluster.server}')" || die "context $ctx is not in your kubeconfig"
ca="$(view '{.clusters[0].cluster.certificate-authority-data}')"
[ -n "$server" ] || die "context $ctx has no cluster server"

# 3. The endpoint is the one the operator named.
[ "${server%/}" = "${expect%/}" ] || die "context $ctx's server is $server, not --expect-server $expect; refusing"
printf 'server   %s (context %s, equals --expect-server)\n' "$server" "$ctx"

# 4. Your context: the cluster at that server is the contract's.
uid="$(kubectl --context "$ctx" get ns kube-system -o jsonpath='{.metadata.uid}')"
[ "$uid" = "$TXE_DAGU_CLUSTER_UID" ] || die "context $ctx reaches kube-system UID $uid, not the contract's $TXE_DAGU_CLUSTER_UID; refusing"

# 5. Your context: a hub is there to forward to. A tunnel bound to a cluster where
# svc/dagu selects no ready pod crash-loops (TXE-9003), so no credential is made for it.
ready="$(kubectl --context "$ctx" -n "$TXE_DAGU_NAMESPACE" get endpointslices \
  -l "kubernetes.io/service-name=${TXE_DAGU_SERVICE#svc/}" \
  -o jsonpath='{range .items[*].endpoints[*]}{.conditions.ready}{"\n"}{end}')"
n_ready="$(printf '%s\n' "$ready" | grep -c '^true$' || true)"
[ "$n_ready" -ge 1 ] || die "$TXE_DAGU_SERVICE in $TXE_DAGU_NAMESPACE on context $ctx has no ready endpoint, so no hub answers there; refusing"
printf 'hub      %s has %s ready endpoint(s) (your context)\n' "$TXE_DAGU_SERVICE" "$n_ready"

umask 077
mkdir -p "$TXE_DAGU_HOME/tunnel"
out="$TXE_DAGU_HOME/tunnel/kubeconfig"
# The new credential is written to a private candidate and checked there. Only a
# candidate that passes replaces the live kubeconfig, so a refused renewal leaves
# the tunnel on the credential it already had.
cand="$(mktemp "$out.XXXXXX")"
made_bak=()
cleanup() {
  local rc=$?
  set +e
  rm -f "$cand" "$cand.expires"
  # Backups made by a run that then replaced nothing are copies of the live file;
  # they are not left behind.
  if [ "$rc" != 0 ] && [ "${swapped:-0}" = 0 ] && [ "${#made_bak[@]}" -gt 0 ]; then rm -f "${made_bak[@]}"; fi
  exit "$rc"
}
trap cleanup EXIT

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
kubectl --kubeconfig "$cand" -n "$TXE_DAGU_NAMESPACE" auth can-i create pods --subresource=portforward >/dev/null \
  || die "the new credential cannot port-forward in $TXE_DAGU_NAMESPACE; kept the previous one"
if kubectl --kubeconfig "$cand" -n "$TXE_DAGU_NAMESPACE" auth can-i get secrets >/dev/null 2>&1; then
  die "the new credential can read Secrets; the dagu-tunnel Role is wider than intended; kept the previous one"
fi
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
had=0 had_exp=0 old_server=""
if [ -e "$out" ] || [ -L "$out" ]; then
  had=1
  old_server="$(kubectl config view --kubeconfig "$out" -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null || true)"
  backup "$out" "$bak"
  if [ -e "$out.expires" ]; then had_exp=1; backup "$out.expires" "$ebak"; fi
fi

# The swap. If the expiry cannot follow the kubeconfig, the previous kubeconfig is
# put back (or the new one removed when there was none), so the two never disagree.
swapped=0
mv -f "$cand" "$out" || die "could not replace $out; nothing replaced"
if ! mv -f "$cand.expires" "$out.expires"; then
  if [ "$had" = 1 ]; then
    if ! { cp -p "$bak" "$out.restore.$$" && mv -f "$out.restore.$$" "$out"; }; then
      die "could not write $out.expires and could not put $bak back; restore it by hand: mv -f $(shell_word "$bak") $(shell_word "$out")"
    fi
  else
    rm -f "$out"
  fi
  swapped=1 # the backups are kept: they are the record of what was there
  die "could not write $out.expires; the previous kubeconfig is back in place"
fi
swapped=1

printf 'wrote    %s (expires %s), server %s\n' "$out" \
  "$(date -r "$(cat "$out.expires")" -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)" "$server"
if [ "$had" = 1 ]; then
  printf 'backup   %s (server %s)\n' "$bak" "${old_server:-unknown}"
  rollback="mv -f $(shell_word "$bak") $(shell_word "$out")"
  if [ "$had_exp" = 1 ]; then
    printf 'backup   %s\n' "$ebak"
    rollback="$rollback && mv -f $(shell_word "$ebak") $(shell_word "$out.expires")"
  else
    rollback="$rollback && rm -f $(shell_word "$out.expires")"
  fi
  printf 'rollback %s\n' "$rollback"
else
  printf 'backup   none: there was no tunnel kubeconfig before\n'
fi
