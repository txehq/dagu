# shellcheck shell=bash disable=SC2034  # sourced; the scripts read these settings
# Shared settings for the txe/worker scripts. Sourced, never run.
#
# Everything durable lives under TXE_DAGU_HOME, outside every git worktree, so
# deleting a coding session's worktree never removes a package, an output or the
# machine's identity.

TXE_DAGU_HOME="${TXE_DAGU_HOME:-$HOME/.local/share/txe-dagu}"
TXE_DAGU_REPO="${TXE_DAGU_REPO:-https://github.com/txehq/dagu.git}"
# The one cluster this tooling may talk to is the one txehq/txe
# config/contracts/staging.yaml binds (TXE-8434). Nothing here names it: no UID, no
# physical context. staging_binding reads both from that contract (TXE-9007).
TXE_DAGU_NAMESPACE="dagu"
TXE_DAGU_TUNNEL_SA="dagu-tunnel"
TXE_DAGU_SERVICE="svc/dagu"
# The coordinator advertises 127.0.0.1:50055 as each task's owner address, so the
# tunnel must expose the coordinator on exactly that local port.
TXE_DAGU_UI_PORT=18080
TXE_DAGU_COORD_PORT=50055
TXE_DAGU_AGENTS_DIR="$HOME/Library/LaunchAgents"
# Where `dagu` is linked so that shells and coding-agent sessions find it by name.
# ~/.local/bin is on the PATH of this Mac's login shells and of the worker agent.
TXE_DAGU_LINK_DIR="${TXE_DAGU_LINK_DIR:-$HOME/.local/bin}"
TXE_DAGU_TUNNEL_LABEL="com.txe.dagu.tunnel"
TXE_DAGU_WORKER_LABEL="com.txe.dagu.worker"
# The credential-expiry watch (TXE-7233): hourly, beside the worker, on every installed machine.
# The label is the one the hand-installed agent of TXE-7226 used, so an install replaces it.
TXE_DAGU_WATCH_LABEL="com.txe.dagu-credential-watch"
# The Linux units (install-systemd.sh, uninstall-systemd.sh). The watch is a oneshot service
# started by its timer.
TXE_DAGU_TUNNEL_UNIT="txe-dagu-tunnel.service"
TXE_DAGU_WORKER_UNIT="txe-dagu-worker.service"
TXE_DAGU_WATCH_SERVICE="txe-dagu-credential-watch.service"
TXE_DAGU_WATCH_TIMER="txe-dagu-credential-watch.timer"
# Every agent and every unit the kit installs. The scripts that start, stop or remove them use
# these lists, and units_test.go fails when a label or unit above is missing from one.
TXE_DAGU_LABELS=("$TXE_DAGU_TUNNEL_LABEL" "$TXE_DAGU_WORKER_LABEL" "$TXE_DAGU_WATCH_LABEL")
TXE_DAGU_UNITS=("$TXE_DAGU_WORKER_UNIT" "$TXE_DAGU_TUNNEL_UNIT" "$TXE_DAGU_WATCH_TIMER" "$TXE_DAGU_WATCH_SERVICE")

die() { printf 'txe-dagu: %s\n' "$*" >&2; exit 1; }

# staging_binding TXE_REPO: set the staging cluster's binding from txehq/txe
# config/contracts/staging.yaml, read at main as this run fetches it into the txe clone
# TXE_REPO (staging_binding.py fetches that ref first and refuses anything it cannot
# place). It sets TXE_DAGU_CLUSTER_UID, the kube-system UID the cluster must answer
# with, for which there is no override; TXE_DAGU_CONTEXT, the contract's context (a
# role alias) unless the caller already set one, which the UID still binds; and
# TXE_DAGU_BINDING_COMMIT and TXE_DAGU_BINDING_DATE, the txe commit read and its date.
staging_binding() {
  local repo="$1" line ctx ns
  [ -n "$repo" ] || die "no txehq/txe clone given: pass --txe-repo PATH or set TXE_DAGU_TXE_REPO"
  line="$(python3 -I "$(dirname "${BASH_SOURCE[0]}")/staging_binding.py" "$repo")" || exit 1
  IFS=$'\t' read -r ctx TXE_DAGU_CLUSTER_UID ns TXE_DAGU_BINDING_COMMIT TXE_DAGU_BINDING_DATE <<<"$line"
  [ -n "$TXE_DAGU_BINDING_DATE" ] || die "staging binding: unexpected output from staging_binding.py"
  TXE_DAGU_CONTEXT="${TXE_DAGU_CONTEXT:-$ctx}"
}

# launchd_reload LABEL PLIST: replace a launchd agent with PLIST's definition
# (TXE-4185). `launchctl bootout` returns before launchd has finished removing the
# service, and a `bootstrap` inside that window fails with "5: Input/output error";
# the plain bootout/bootstrap pair therefore left an agent unloaded on the -6 cutover.
# Here the service is booted out, then `launchctl print` is polled, at most
# TXE_DAGU_LAUNCHD_WAIT_TRIES times TXE_DAGU_LAUNCHD_POLL_SECONDS apart (20 s), until
# launchd no longer finds it (exit 113); only then is it bootstrapped, with at most
# TXE_DAGU_LAUNCHD_BOOTSTRAP_TRIES attempts on exit 5. A service that was not loaded
# (bootout exit 3, "No such process") is bootstrapped at once. Every other launchctl
# failure, including a domain launchd cannot act on (print exit 125), ends the install
# with the label and launchd's own message, so an agent is never left silently
# unloaded; nothing here restarts a service beyond the one bootstrap.
launchd_reload() {
  local label="$1" plist="$2" domain out rc i
  domain="gui/$(id -u)"
  local tries="${TXE_DAGU_LAUNCHD_WAIT_TRIES:-40}" poll="${TXE_DAGU_LAUNCHD_POLL_SECONDS:-0.5}"
  local boots="${TXE_DAGU_LAUNCHD_BOOTSTRAP_TRIES:-3}"
  if out="$(launchctl bootout "$domain/$label" 2>&1)"; then rc=0; else rc=$?; fi
  case "$rc" in
    0 | 3) ;; # 0: launchd has begun removing it; 3: it was not loaded
    *) die "$label: launchctl bootout failed ($rc): $out" ;;
  esac
  rc=0
  for ((i = 0; i < tries; i++)); do
    if out="$(launchctl print "$domain/$label" 2>&1)"; then rc=0; else rc=$?; fi
    case "$rc" in
      113) break ;;       # launchd no longer finds the service
      0) sleep "$poll" ;; # still being removed
      *) die "$label: launchctl print failed ($rc): $out" ;;
    esac
  done
  [ "$rc" = 113 ] || die "$label: still loaded after $tries checks ($poll s apart) following bootout, so it was not bootstrapped; see 'launchctl print $domain/$label', then run the install again"
  for ((i = 1; i <= boots; i++)); do
    if out="$(launchctl bootstrap "$domain" "$plist" 2>&1)"; then return 0; else rc=$?; fi
    [ "$rc" = 5 ] || die "$label: launchctl bootstrap failed ($rc): $out"
    if [ "$i" -lt "$boots" ]; then sleep "$poll"; fi
  done
  die "$label: launchctl bootstrap failed with 5 (Input/output error) $boots times; the agent is not loaded; run the install again"
}

# link_dagu_on_path: make `dagu` resolve to this install by linking
# TXE_DAGU_LINK_DIR/dagu to TXE_DAGU_HOME/bin/dagu, the link install.sh moves to
# each new version. A `dagu` already there that is not that link was put there by
# something else: it is named and left alone, never replaced. Neither case fails
# the install; the binary is always reachable by its full path.
link_dagu_on_path() {
  local target="$TXE_DAGU_HOME/bin/dagu" link="$TXE_DAGU_LINK_DIR/dagu" made
  # A link stores its target as written, and a relative one resolves from the
  # link's own directory, so the target is made absolute first.
  case "$target" in /*) ;; *) target="$PWD/$target" ;; esac
  if [ -L "$link" ] && [ "$(readlink "$link")" = "$target" ]; then
    printf 'path     %s -> %s\n' "$link" "$target"
  else
    # os.symlink creates exactly this pathname or fails: an existing file,
    # symlink or directory there, even one that appeared a moment ago, is never
    # written into or replaced (ln -s would put the link inside a directory).
    made="$(mkdir -p "$TXE_DAGU_LINK_DIR" 2>/dev/null && python3 -I -c '
import os, sys
try:
    os.symlink(sys.argv[1], sys.argv[2])
    print("made")
except FileExistsError:
    print("exists")
except OSError:
    print("failed")' "$target" "$link" 2>/dev/null)" || made=failed
    case "$made" in
      made) printf 'path     %s -> %s\n' "$link" "$target" ;;
      exists) printf 'path     not linked: %s is not this install'"'"'s link; run %s, or remove it and install again\n' \
                "$link" "$target" >&2 ;;
      *) printf 'path     not linked: could not create %s; run %s\n' "$link" "$target" >&2 ;;
    esac
  fi
  case ":$PATH:" in
    *":$TXE_DAGU_LINK_DIR:"*) ;;
    *) printf 'path     %s is not on this shell'"'"'s PATH; add it so dagu resolves by name\n' \
         "$TXE_DAGU_LINK_DIR" >&2 ;;
  esac
}

# shell_word WORD: WORD as one word of a command that can be run as printed: as it
# is when it holds only letters, digits and _ . / : @ + -, otherwise single-quoted.
shell_word() {
  case "$1" in
    "" | *[!A-Za-z0-9_./:@+-]*) printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")" ;;
    *) printf '%s' "$1" ;;
  esac
}

# channel_next_steps HUB_URL: what a machine prepared on the worker channel with no
# credential yet does next (TXE-5806). The sign-in names this install's binary by its
# absolute path, never `dagu`: on a machine with the developer CLI, `dagu` on PATH is
# its wrapper, which keeps `dagu txe login` in the developer's own context store, so
# the machine's `txe` context, the one `dagu txe enrol` reads the hub from, would never
# be created. `machine create` works from either store, enrol always runs with the
# machine's (TXE-4734), and the install line is this script's own.
channel_next_steps() {
  local hub_url="$1" bin="$TXE_DAGU_HOME/bin/dagu"
  case "$bin" in /*) ;; *) bin="$PWD/$bin" ;; esac
  printf 'next:\n  %s txe login --hub %s\n' "$(shell_word "$bin")" "$(shell_word "$hub_url")"
  printf '    (this machine'"'"'s own binary, by path: a dagu on PATH may be the developer CLI, whose login signs the developer'"'"'s store in, not this machine'"'"'s)\n'
  printf '  dagu txe machine create\n  dagu txe enrol --client-id <this machine'"'"'s worker client> --wait 15m\n  run this install again with --hub-url\n'
}

# worker_credential GIVEN PATH MACHINE_ID: print the machine credential file the
# worker agent is to pass, or nothing. GIVEN is 1 when --credential-file named PATH,
# and "none" for --no-credential: nothing is passed and no file is read, moved or
# removed. Otherwise enrol's default, TXE_DAGU_HOME/worker-credential.json, is used
# when it exists (a dangling link included, so it is refused rather than ignored). A
# file that is not a usable credential for MACHINE_ID fails with the reason on stderr.
worker_credential() {
  local given="$1" path="$2" machine_id="$3" default="$TXE_DAGU_HOME/worker-credential.json"
  [ "$given" != none ] || return 0
  if [ "$given" != 1 ]; then
    if [ -e "$default" ] || [ -L "$default" ]; then path="$default"; else return 0; fi
  fi
  python3 -I "$(dirname "${BASH_SOURCE[0]}")/agents.py" check-credential "$path" "$machine_id" >&2 || return 1
  printf '%s\n' "$path"
}

# json_field FILE KEY: print one top-level string field of a JSON file.
json_field() {
  python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

# watch_webhook GIVEN EXISTING: print the webhook file the credential watch posts to (TXE-7233).
# GIVEN is --alert-webhook-file's value, or empty; EXISTING is the file the installed watch
# already passes, or empty. With neither, TXE_DAGU_HOME/alert-webhook.url is used when it exists.
# The file holds a secret URL, so it must be an absolute path to a regular file owned by this user
# and readable by no one else, and hold a URL that `credential-watch.py --check-webhook` accepts;
# otherwise the reason goes to stderr and this returns 1. With no
# file at all it prints nothing and returns 2: the caller decides whether that may pass.
watch_webhook() {
  local path="${1:-${2:-}}" default="$TXE_DAGU_HOME/alert-webhook.url"
  if [ -z "$path" ]; then
    if [ -e "$default" ] || [ -L "$default" ]; then path="$default"; else return 2; fi
  fi
  python3 -I - "$path" <<'PY' || return 1
import os, stat, sys
path = sys.argv[1]
def refuse(why):
    sys.exit("alert webhook file refused: %s %s" % (path, why))
if not os.path.isabs(path):
    refuse("is not an absolute path")
try:
    st = os.lstat(path)
except OSError:
    refuse("does not exist")
if stat.S_ISLNK(st.st_mode):
    refuse("is a symlink; give the file itself")
if not stat.S_ISREG(st.st_mode):
    refuse("is not a regular file")
if st.st_uid != os.getuid():
    refuse("is not owned by this user")
if st.st_mode & 0o077:
    refuse("has mode %#o; it must be readable by its owner only (0600)" % stat.S_IMODE(st.st_mode))
PY
  # The URL is checked by the watch that posts to it, so the install and the watch refuse the same
  # URLs (TXE-7313). Its reason names the defect only, never any part of the URL.
  local why
  if ! why="$(python3 -I "$(dirname "${BASH_SOURCE[0]}")/credential-watch.py" --check-webhook "$path" 2>&1 >/dev/null)"; then
    printf 'alert webhook file refused: %s\n' "$why" >&2
    return 1
  fi
  printf '%s\n' "$path"
}
