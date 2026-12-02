#!/usr/bin/env bash
# Write the tunnel's own kubeconfig: a short credential that can do nothing but
# port-forward to the dagu Service (TXE-3727).
#
#   txe/worker/tunnel-credential.sh --expect-server URL [--txe-repo PATH] [--duration 336h]
#                                   [--keep-previous]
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
# Then your context creates the token's binding object, an empty Opaque Secret
# dagu/dagu-tunnel-binding-<utc>-<8 hex> that holds no data, and asks the API server for a
# token for ServiceAccount dagu/dagu-tunnel BOUND to that Secret (TokenRequest,
# --bound-object-kind Secret, its name and UID). The API server accepts such a token
# only while that Secret, with that UID, exists, so deleting the Secret revokes this
# one token and no other (TXE-9528). A token without a bound object can be revoked only
# by recreating the ServiceAccount, which kills every token it has (TXE-9524). A token
# whose claims do not name this run's Secret is refused before it is written.
# That account's Role, delivered by txehq/txe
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
# A run that does not leave its token in place deletes the binding Secret it made.
#
# Rotation never leaves the machine without a working credential: mint the new token,
# prove it, swap it in, prove the live file, and only then revoke the previous token by
# deleting the binding Secret its claims name (after checking that Secret's UID is the
# one in the claims). The revocation is proved, not assumed: the previous token
# answered before the delete and must then get 401 Unauthorized from the API server,
# which is told apart from 403 Forbidden, a network failure and a timeout, and the
# new token must still answer. A revocation that is not proved exits 3 with the new
# credential in place. A running port-forward keeps the stream it opened with the
# previous token; its next start reads the new file. --keep-previous leaves the
# previous token valid and prints the command that revokes it. A previous token with
# no binding object (minted before TXE-9528), one for another server, or one this
# script cannot read is left alone and said so.
#
# Duration: 336 h (14 days) by default. The credential watch pages 7 days before
# expiry, so this is a weekly rotation by hand (your context renews through a browser,
# which no agent can do). It bounds an exposure nobody noticed to 14 days instead of
# 30; one that is noticed is revoked by deleting its binding Secret.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=txe/worker/lib.sh
. "$here/lib.sh"

duration="336h"
expect=""
keep_previous=0
repo="${TXE_DAGU_TXE_REPO:-}"
# How long the previous token may still answer after its binding Secret is deleted
# (the API server reads Secrets through a cache).
revoke_wait="${TXE_DAGU_REVOKE_WAIT:-30}"
binding_prefix="dagu-tunnel-binding-"
while [ $# -gt 0 ]; do
  case "$1" in
    --duration) duration="${2:-}"; shift 2 ;;
    --keep-previous) keep_previous=1; shift ;;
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
made_bak=() cand="" locked=0 changed=0 swapped=0 restored=0 binding="" binding_uid=""
# delete_owned NAME UID: delete Secret NAME only if its UID is still UID, in one request
# (DeleteOptions preconditions), so a Secret of the same name that another run or
# machine made is never touched. The body file is this function's own mktemp.
delete_owned() {
  local body rc=0
  body="$(mktemp "$TXE_DAGU_HOME/tunnel/delete.XXXXXX")" || return 1
  printf '{"kind":"DeleteOptions","apiVersion":"v1","preconditions":{"uid":"%s"}}' "$2" >"$body" || rc=1
  if [ "$rc" = 0 ]; then
    kubectl --context "$ctx" delete --raw "/api/v1/namespaces/$TXE_DAGU_NAMESPACE/secrets/$1" -f "$body" >/dev/null || rc=$?
  fi
  rm -f "$body"
  return "$rc"
}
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
      restored=1
      printf 'txe-dagu: the swap did not complete; the previous files are back in place; the backups are kept\n' >&2
    else
      printf 'txe-dagu: the swap did not complete and could not put the previous files back; the backups are kept; restore by hand: %s\n' "$rollback" >&2
    fi
  fi
  # This run's binding Secret, when its token is not the one in place: deleting it
  # revokes a token nobody uses. Only a Secret whose UID this run was given is deleted,
  # and only with that UID as a precondition: a create that failed (AlreadyExists: a
  # Secret of that name is someone else's) deletes nothing. It stays when a failed swap
  # could not put the previous files back, because the live kubeconfig may then hold
  # that token.
  if [ "$swapped" = 0 ] && { [ "$changed" = 0 ] || [ "$restored" = 1 ]; }; then
    if [ -n "$binding_uid" ]; then
      if delete_owned "$binding" "$binding_uid"; then
        printf 'txe-dagu: deleted this run'\''s binding Secret %s/%s (UID %s)\n' "$TXE_DAGU_NAMESPACE" "$binding" "$binding_uid" >&2
      else
        printf 'txe-dagu: could not delete this run'\''s binding Secret %s/%s (UID %s); check its UID, then delete it: kubectl --context %s -n %s delete secret %s\n' \
          "$TXE_DAGU_NAMESPACE" "$binding" "$binding_uid" "$(shell_word "$ctx")" "$TXE_DAGU_NAMESPACE" "$binding" >&2
      fi
    elif [ -n "$binding" ]; then
      printf 'txe-dagu: this run has no UID for Secret %s/%s, so it deleted nothing; if that Secret carries this run'\''s creation time and no token uses it, delete it by hand\n' \
        "$TXE_DAGU_NAMESPACE" "$binding" >&2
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
stamp="$(date -u +%Y%m%dT%H%M%SZ)"

# Your context: the binding object. It holds no data; its only use is that the token
# minted for it dies when it is deleted. The name carries 32 random bits beside the
# stamp: the lock is this machine's only, and two machines may renew in one second.
# The exit cleanup deletes it only by the UID the create returned; a create that
# kubectl reports as failed leaves no UID, and the cleanup names the Secret instead.
rand="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
[ "${#rand}" = 8 ] || die "could not read 4 random bytes for the binding Secret's name; nothing replaced"
binding="$binding_prefix$(printf '%s' "$stamp" | tr '[:upper:]' '[:lower:]')-$rand"
binding_uid="$(printf '{"apiVersion":"v1","kind":"Secret","type":"Opaque","metadata":{"name":"%s","namespace":"%s","labels":{"app.kubernetes.io/name":"dagu","app.kubernetes.io/part-of":"txe","txe.dev/dagu-tunnel-binding":"true"},"annotations":{"txe.dev/purpose":"binds one dagu-tunnel token; deleting this Secret revokes that token (TXE-9528)"}}}' \
  "$binding" "$TXE_DAGU_NAMESPACE" \
  | kubectl --context "$ctx" create -f - -o jsonpath='{.metadata.uid}')" \
  || die "could not create the binding Secret $TXE_DAGU_NAMESPACE/$binding through context $ctx; nothing replaced"
[ -n "$binding_uid" ] || die "the binding Secret $TXE_DAGU_NAMESPACE/$binding came back with no UID; nothing replaced"
printf 'binding  Secret %s/%s, UID %s (your context)\n' "$TXE_DAGU_NAMESPACE" "$binding" "$binding_uid"

# Your context: the TokenRequest, bound to that Secret by name and UID. The token goes
# straight from kubectl into the file through python's stdin; it is never in an
# argument, an environment variable or the terminal. Its claims must name this run's
# Secret: an API server that ignored the binding would return a token only recreating
# the ServiceAccount could revoke, and that is refused.
kubectl --context "$ctx" -n "$TXE_DAGU_NAMESPACE" create token "$TXE_DAGU_TUNNEL_SA" --duration "$duration" \
  --bound-object-kind Secret --bound-object-name "$binding" --bound-object-uid "$binding_uid" \
  | python3 -I -c '
import base64, json, os, sys
out, server, ca, ns, binding, binding_uid = sys.argv[1:]
token = sys.stdin.read().strip()
if not token:
    sys.exit("txe-dagu: the API server returned no token")
claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
k8s = claims.get("kubernetes.io") or {}
bound = k8s.get("secret") or {}
if k8s.get("namespace") != ns or bound.get("name") != binding or bound.get("uid") != binding_uid:
    sys.exit("txe-dagu: the API server returned a token that is not bound to Secret %s/%s (UID %s); "
             "only recreating the ServiceAccount could revoke it; refusing, nothing replaced" % (ns, binding, binding_uid))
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
' "$cand" "$server" "$ca" "$TXE_DAGU_NAMESPACE" "$binding" "$binding_uid"

# The tunnel ServiceAccount's own identity: the credential does what the tunnel
# needs at that server, and no more than that.
# `auth can-i` prints yes or no; only those exact answers count, so an API error
# (which also exits non-zero) is never read as a denial.
can_i() { local cfg="$1"; shift; kubectl --kubeconfig "$cfg" -n "$TXE_DAGU_NAMESPACE" auth can-i "$@" 2>/dev/null || true; }
[ "$(can_i "$cand" create pods --subresource=portforward)" = yes ] \
  || die "the new credential cannot port-forward in $TXE_DAGU_NAMESPACE (or the check failed); kept the previous one"
case "$(can_i "$cand" get secrets)" in
  no) ;;
  yes) die "the new credential can read Secrets; the dagu-tunnel Role is wider than intended; kept the previous one" ;;
  *) die "could not check whether the new credential can read Secrets; kept the previous one" ;;
esac
kubectl --kubeconfig "$cand" -n "$TXE_DAGU_NAMESPACE" get "$TXE_DAGU_SERVICE" -o name >/dev/null \
  || die "the new credential cannot get $TXE_DAGU_SERVICE at $server; kept the previous one"

# Back up what is replaced. A backup that cannot be made, or that differs from the
# file it copies, stops the run before anything is replaced.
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

# The previous token: revoke it by deleting its binding Secret, now that the new one is
# in place and proved. Only a token this script could have minted is touched: one at
# the same server, in this namespace, bound to a Secret named by this script.
# probe KUBECONFIG: how the API server answers that kubeconfig's token, one word:
#   ok            it authenticated (auth whoami answered)
#   unauthorized  401: the token is not accepted, which is what revocation means
#   forbidden     403: the token authenticated but was refused; NOT revoked
#   timeout       the request timed out; nothing is known about the token
#   network       the server could not be reached; nothing is known about the token
#   error         anything else
# kubectl never prints a bearer token in an error, and only the word is printed here.
probe() {
  local err rc=0
  err="$(kubectl --kubeconfig "$1" --request-timeout=10s auth whoami -o jsonpath='{.status.userInfo.username}' 2>&1 >/dev/null)" || rc=$?
  if [ "$rc" = 0 ]; then echo ok; return; fi
  case "$err" in
    *"(Unauthorized)"*) echo unauthorized ;;
    *"(Forbidden)"*|*" is forbidden"*) echo forbidden ;;
    *"Client.Timeout"*|*"i/o timeout"*|*"deadline exceeded"*|*"TLS handshake timeout"*|*"timed out"*) echo timeout ;;
    *"Unable to connect"*|*"connection refused"*|*"no such host"*|*"network is unreachable"*|*"connection reset"*) echo network ;;
    *) echo error ;;
  esac
}
prev=""
if [ "$had" = 1 ]; then
  prev="$(python3 -I -c '
import base64, json, sys
try:
    with open(sys.argv[1]) as f:
        cfg = json.load(f)
    token = next(u["user"]["token"] for u in cfg.get("users") or [] if (u.get("user") or {}).get("token"))
    claims = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "=="))
except Exception:
    print("unreadable")
    sys.exit(0)
k8s = claims.get("kubernetes.io") or {}
bound = k8s.get("secret") or {}
if bound.get("name") and bound.get("uid"):
    print("bound %s %s %s" % (k8s.get("namespace", ""), bound["name"], bound["uid"]))
else:
    print("unbound")
' "$bak")" || prev="unreadable"
fi
read -r prev_kind prev_ns prev_name prev_uid <<EOF
${prev:-none}
EOF
revoke_cmd="kubectl --context $(shell_word "$ctx") -n $TXE_DAGU_NAMESPACE delete secret ${prev_name:-}"
case "$prev_kind" in
  none) printf 'previous none\n'; printf 'rollback %s\n' "$rollback"; exit 0 ;;
  unreadable)
    printf 'previous %s holds no token this script can read; left alone\n' "$bak"
    printf 'rollback %s\n' "$rollback"; exit 0 ;;
  unbound)
    printf 'previous token has no binding object (minted before TXE-9528): it stays valid until it expires, and only recreating ServiceAccount %s/%s revokes it\n' \
      "$TXE_DAGU_NAMESPACE" "$TXE_DAGU_TUNNEL_SA"
    printf 'rollback %s\n' "$rollback"; exit 0 ;;
esac
if [ "${old_server%/}" != "${server%/}" ] || [ "$prev_ns" != "$TXE_DAGU_NAMESPACE" ] \
  || [ "${prev_name#"$binding_prefix"}" = "$prev_name" ] || [ "$prev_name" = "$binding" ]; then
  printf 'previous token is bound to Secret %s/%s at %s, not one of this script'\''s at %s; left alone\n' \
    "$prev_ns" "$prev_name" "${old_server:-unknown}" "$server"
  printf 'rollback %s\n' "$rollback"; exit 0
fi
if [ "$keep_previous" = 1 ]; then
  printf 'previous token is still valid (--keep-previous); revoke it with: %s\n' "$revoke_cmd"
  printf 'rollback %s\n' "$rollback"; exit 0
fi

# The previous token must answer before the delete, or its 401 afterwards proves nothing.
before="$(probe "$bak")"
[ "$before" = ok ] || printf 'previous token was already refused before revocation (%s); the check below cannot show the delete revoked it\n' "$before"
live_uid="$(kubectl --context "$ctx" -n "$TXE_DAGU_NAMESPACE" get secret "$prev_name" --ignore-not-found -o jsonpath='{.metadata.uid}')" \
  || { printf 'txe-dagu: the new credential is in place; could not read the previous binding Secret %s/%s; revoke by hand: %s\n' "$TXE_DAGU_NAMESPACE" "$prev_name" "$revoke_cmd" >&2; exit 3; }
if [ -z "$live_uid" ]; then
  printf 'previous binding Secret %s/%s is already gone\n' "$TXE_DAGU_NAMESPACE" "$prev_name"
elif [ "$live_uid" != "$prev_uid" ]; then
  printf 'txe-dagu: the new credential is in place; Secret %s/%s has UID %s, not the previous token'\''s %s, so it binds another token; not deleted\n' \
    "$TXE_DAGU_NAMESPACE" "$prev_name" "$live_uid" "$prev_uid" >&2
  exit 3
else
  delete_owned "$prev_name" "$prev_uid" \
    || { printf 'txe-dagu: the new credential is in place; could not delete the previous binding Secret; revoke by hand: %s\n' "$revoke_cmd" >&2; exit 3; }
  printf 'revoke   deleted Secret %s/%s (UID %s), the previous token'\''s binding\n' "$TXE_DAGU_NAMESPACE" "$prev_name" "$prev_uid"
fi

# The proof: the previous token gets 401, and the new one still answers.
deadline=$((SECONDS + revoke_wait))
after="$(probe "$bak")"
while [ "$after" != unauthorized ] && [ "$SECONDS" -lt "$deadline" ]; do
  sleep 2
  after="$(probe "$bak")"
done
now="$(probe "$out")"
if [ "$after" != unauthorized ]; then
  printf 'txe-dagu: the new credential is in place, but the previous token'\''s revocation is NOT proven: the API server answered it with %s, not 401 Unauthorized, %ss after the delete; the new token answers %s\n' \
    "$after" "$revoke_wait" "$now" >&2
  exit 3
fi
if [ "$now" != ok ] || [ "$(can_i "$out" create pods --subresource=portforward)" != yes ]; then
  printf 'txe-dagu: the previous token is revoked (401), but the new credential no longer answers or cannot port-forward (%s); run this script again\n' "$now" >&2
  exit 3
fi
printf 'proof    previous token: %s before the delete, 401 Unauthorized after; new token: authenticated and can port-forward\n' "$before"
printf 'backup   %s holds the revoked token: no rollback to it\n' "$bak"
