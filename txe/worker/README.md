# Local Dagu worker (macOS; Linux in "Linux (systemd)")

Runs Connor's jobs on his machine for the Dagu service in the TXE staging cluster (the one
txehq/txe `config/contracts/staging.yaml` binds, namespace `dagu`). The service schedules a job; this worker runs its
scripts locally with local tools and credentials, and returns status, logs and artifacts to the
service. Two launchd agents keep it running whether or not a coding session is open.

| Agent | What it runs |
|---|---|
| `com.txe.dagu.tunnel` | `kubectl port-forward` from `127.0.0.1:18080` to the UI/API and from `127.0.0.1:50055` to the coordinator, using a credential that can only port-forward in `dagu`. It runs under `tunnel/tunnel-supervise.py`, which replaces a forward whose connection is dead (see "Tunnel drop") |
| `com.txe.dagu.worker` | `dagu worker`. Its id is this machine's `mch_` id, its labels are `txe.machine` and `txe.owner`, and it reaches the coordinator at `127.0.0.1:50055`. Once the machine is enrolled, it presents the machine credential (see "Machine credential"). It listens on nothing: `--worker.health-port 0` turns off dagu's default health server, which would otherwise answer on `*:8092`, every interface, with no auth (TXE-7850). `installed_listeners_test.go` runs the rendered worker and fails if it opens any inet listener |


On the worker channel (`txe/worker/HTTPS-CHANNEL.md`), give `install.sh --hub-url <https address>`, or the same to `install-systemd.sh`. This machine then needs no `kubectl`, no kubeconfig and no tunnel. No tunnel agent is written, and one left by an earlier install is stopped and removed.

A new machine:

```sh
txe/worker/install.sh --tag <tag> --owner-id <own_...> --hub-url https://<hub>   # prepares; nothing starts, and it
                                                                                 # prints these steps with this machine's binary by path
~/.local/share/txe-dagu/bin/dagu txe login --hub https://<hub>                   # the machine's own binary: a `dagu` on PATH may be the
                                                                                 # developer CLI, whose login signs the developer's store in
dagu txe machine create                                                          # once, by the owner
dagu txe enrol --client-id <this machine's worker client> --wait 15m
txe/worker/install.sh --tag <tag> --hub-url https://<hub>                        # the worker starts
```

A machine moving off the port-forward. Job, probe and reviewer steps reach the hub through this machine's `txe` context, and their credential is bound to that context's address, so the context moves first and enrolment follows it:

```sh
~/.local/share/txe-dagu/bin/dagu txe login --hub https://<hub>   # the machine's own binary, as above; refused while the
                                                                 # context names the old address, and prints the exact
                                                                 # command that removes it: run that, then sign in again
dagu txe enrol --client-id <this machine's worker client> --wait 15m             # and the reviewer's, if it has one
txe/worker/install.sh --tag <tag> --hub-url https://<hub>
```

To roll back, the tunnel comes back first, because the old address answers only through it. Run `tunnel-credential.sh`, which needs `kubectl`, and install again without `--hub-url`, which writes the tunnel back and starts the worker on it. Then point the `txe` context at the port-forward as above, and enrol again so that job steps' credential is bound to that address.

## Layout

Everything lives under `~/.local/share/txe-dagu`, outside every git worktree.

| Path | Contents | Lifetime |
|---|---|---|
| `machine.json` | `machine_id`, `owner_id`, display name | written once, by `dagu txe machine create` or the first install; nothing changes it after that |
| `bin/dagu-<version>`, `bin/dagu` | every installed binary with its build record; `dagu` points at the current one | kept across upgrades |
| `packages/` | job packages (written by the CLI, TXE-3408) | kept |
| `outputs/` | job outputs and deliverables, `outputs/<job id>/` | kept |
| `receipts/`, `client/`, `skill/` | registration receipts, the CLI's context store with its API key, the shared skill (all owned by the CLI, TXE-3408) | kept |
| `tunnel/kubeconfig`, `tunnel/kubeconfig.expires` | the tunnel's ServiceAccount token, bound to Secret `dagu/dagu-tunnel-binding-<utc>-<8 hex>` (TXE-9528), mode 0600, and its expiry | renewed by `tunnel-credential.sh` |
| `tunnel/kubeconfig.bak-<UTC>`, `tunnel/kubeconfig.expires.bak-<UTC>` | what each renewal replaced, mode 0600; once the renewal proved the previous token revoked, that token is dead | kept; yours to remove once the new credential works |
| `tunnel/tunnel-supervise.py`, `tunnel/supervise-state.json` | the tunnel supervisor, and the times it replaced the forward in the last hour | the script is replaced by each install |
| `worker-credential.json`, `worker-credential.json.lock` | the worker's machine credential, mode 0600, and the lock the worker holds while renewing it | written by `dagu txe enrol`; the worker, and a job step presenting the credential, rewrite it when the provider rotates the refresh token. Every write, failed ones included, logs one `txe.machine_credential.write` event in the writing process's log (the worker's in `logs/`, a step's in its run log): the writer, the operation, the outcome, the time, the pid and the machine, never a token |
| `worker-home/` | the worker's `DAGU_HOME` | kept |
| `bin/credential-watch.py`, `credential-watch/state.json` | the credential watch, and the findings it has delivered | the script is replaced by each install |
| `alert-webhook.url` | the alert webhook's URL, mode 0600, if the install is not given another file | yours to write |
| `logs/` | agent logs | kept |

A continuity scan (`dagu txe continuity`) classifies every path in this table and refuses anything
else in the home. A script here that adds a path to the home also adds its rule to
`machineHomeRules` in `internal/txe/continuity/scan.go`; `TestInstallerHomePathsAreClassified`
fails until it does. The scan never opens `alert-webhook.url` or the credentials.

## Install

The cluster side (namespace, Service, the `dagu-tunnel` ServiceAccount and its Role) comes from
txehq/txe `kubernetes/dagu` and must exist first.

```sh
txe/worker/tunnel-credential.sh --txe-repo ~/Projects/txe --expect-server https://<api server>   # your own context, once
txe/worker/install.sh --tag txe-v2.18.2-2 --owner-id own_... --alert-webhook-file /abs/webhook.url
txe/worker/status.sh
```

### The tunnel credential

`tunnel-credential.sh` names no cluster itself (TXE-9007). Which cluster staging is comes from
txehq/txe `config/contracts/staging.yaml` (TXE-8434): its `cluster.context`, a role alias your
kubeconfig maps to the physical cluster, and its kube-system UID. The script reads that file at the
commit it fetches, in this run, from `main` of the txe clone's origin (`--txe-repo`, or
`TXE_DAGU_TXE_REPO`; there is no default), through a ref of its own that it deletes again; never
from the clone's working tree or what the clone had fetched before. It refuses a clone whose origin
fetches from anywhere but github.com/txehq/txe, a fetch that fails, and a contract it cannot place.
`TXE_DAGU_CONTEXT` names another context of the same cluster; the UID still binds it, and nothing
overrides the UID.

Before it mints or writes anything it checks, in order: the context's server equals
`--expect-server` (required, compared exactly, a trailing slash aside; kubeconfig metadata only);
kube-system's UID through your context equals the contract's; and `svc/dagu` has at least one
ready endpoint, read through your context, so a cluster with no hub gets no credential. A read
that fails is a refusal even when it printed a passing answer. The new credential is then proved
with its own identity: it can port-forward, cannot read Secrets (only kubectl's exact `no`
counts; a check that errors refuses), and can get `svc/dagu`. One run at a time holds
`tunnel/renew.lock`; a run that finds it refuses, and names it for removal if no run is going.

It replaces `tunnel/kubeconfig` and `tunnel/kubeconfig.expires` only after copying them, mode 0600,
to `kubeconfig.bak-<UTC>` and `kubeconfig.expires.bak-<UTC>`, and it prints both paths, the old
server and the rollback command:

```sh
mv -f ~/.local/share/txe-dagu/tunnel/kubeconfig.bak-<UTC> ~/.local/share/txe-dagu/tunnel/kubeconfig \
  && mv -f ~/.local/share/txe-dagu/tunnel/kubeconfig.expires.bak-<UTC> ~/.local/share/txe-dagu/tunnel/kubeconfig.expires
```

Each of the two files that exists is backed up on its own. A run that fails before the swap
replaces nothing and leaves no backup. A swap that begins and does not finish, because a move
fails or a signal (HUP, INT, TERM) lands between the two moves, puts both files back from the
backups before the run ends and keeps the backups; if even that fails it says so and prints the
rollback command. No token is printed, old or new.

#### Bound to its own Secret, so one token can be revoked (TXE-9528)

Each run creates an empty Opaque Secret, `dagu/dagu-tunnel-binding-<utc>-<8 hex>`, labelled
`txe.dev/dagu-tunnel-binding=true`, and asks for the token bound to it
(`kubectl create token dagu-tunnel --bound-object-kind Secret --bound-object-name … --bound-object-uid …`).
The Secret holds no data. The API server accepts the token only while that Secret, with that UID,
exists, so **deleting the Secret revokes that one token and no other**. A token with no bound object
(every token minted before this change) can be revoked only by recreating the ServiceAccount, which
kills every token it has (TXE-9524). The script refuses a token whose claims do not name its own
Secret, by name, UID and namespace, before it writes anything. Any run that does not leave its token
in place deletes the Secret it made. Every delete the script makes carries the Secret's UID as a
precondition (`DeleteOptions.preconditions.uid`), so it removes only the Secret whose UID it was
given and never another of the same name; the name also carries 8 random hex digits, because the
renewal lock is per machine. The Secret is created and deleted through your context, the
same one that already asks for the token (only `txe:cluster-admins` may); the `dagu-tunnel` Role
is unchanged, and txehq/txe `kubernetes/dagu` still declares no Secret, because these are made at
run time.

The token lasts **336 h (14 days)** by default (`--duration`). The credential watch pages 7 days
before expiry, so in practice this is a weekly rotation by hand: your context renews through a
browser, which no agent can do. A leak nobody noticed is bounded to 14 days instead of 30; one that
is noticed is revoked in seconds.

**Rotation never leaves the machine without a working credential.** The order is: create the new
binding, mint, prove the candidate, back up, swap, and only then revoke the previous token. The
script reads the Secret named in the previous token's claims (from the backup), checks that the
Secret's UID is the one in those claims, deletes it, and proves the result:

1. the previous token answered (`auth whoami`) **before** the delete, or a later 401 proves nothing,
   and the script says so;
2. after the delete the previous token gets **401 Unauthorized** (it retries for up to 30 s,
   `TXE_DAGU_REVOKE_WAIT`, because the API server reads Secrets through a cache);
3. the new token still authenticates and can port-forward.

Only a 401 counts. 403 Forbidden means the token still authenticates; a network failure (connection
refused, unreachable) or a timeout says nothing about the token. Any of these exits 3 with
`revocation is NOT proven` and the answer it got, with the new credential in place. The running
port-forward keeps the stream it opened; its next start reads the new file. The backup then holds a
revoked token, so no rollback is printed. A previous token with no binding object, one for another
server, or one bound to a Secret this script did not make is left alone and said so. `--keep-previous`
skips the revocation and prints the command for it.

To revoke a token by hand, for example after an exposure (your context; revoking the live token
leaves the tunnel with no working credential until the script runs again), find its binding from
**the token's own claims**, never from the list of labelled Secrets: every machine that uses this
cluster makes them with the same label, and after a rollback or `--keep-previous` the newest one is
not the live token's. Set `cfg` to the file that holds the exposed token (the live kubeconfig, or a
backup); the reader prints the namespace, the Secret's name and its UID, never the token:

```sh
cfg=~/.local/share/txe-dagu/tunnel/kubeconfig
python3 -I - "$cfg" <<'EOF'
import base64, json, sys
token = json.load(open(sys.argv[1]))["users"][0]["user"]["token"]
k8s = json.loads(base64.urlsafe_b64decode(token.split(".")[1] + "==")).get("kubernetes.io", {})
sec = k8s.get("secret") or {}
print(k8s.get("namespace"), sec.get("name", "UNBOUND"), sec.get("uid", "-"))
EOF
kubectl --kubeconfig "$cfg" auth whoami; echo rc=$?                 # before: the username, rc=0
# Delete that Secret only while it still has that UID (409 Conflict otherwise):
printf '{"kind":"DeleteOptions","apiVersion":"v1","preconditions":{"uid":"%s"}}' '<uid>' >"$TMPDIR/revoke.json"
kubectl --context <ctx> delete --raw /api/v1/namespaces/dagu/secrets/<name> -f "$TMPDIR/revoke.json"
kubectl --kubeconfig "$cfg" auth whoami; echo rc=$?                 # after: "(Unauthorized)", rc=1
```

`UNBOUND` means the token has no binding object (minted before TXE-9528): only recreating the
ServiceAccount revokes it (TXE-9524).

`error: You must be logged in to the server (Unauthorized)` is the revocation. `Forbidden`,
`Unable to connect to the server` or a timeout is not; check again. kubectl never prints the bearer
token in either answer.
The tunnel agent picks the new file up at its next kubectl start; the script restarts nothing.

The install refuses a machine with no alert webhook: see "Credential watch".

The owner id is minted once for the installation (`txe/worker/mint-id.sh own`) and recorded with
the service. Pass it only on the first install. If `dagu txe machine create` has already run, it
wrote `machine.json` and the installer takes the owner from there.

The installer links `~/.local/bin/dagu` to `bin/dagu`, so shells and coding-agent sessions run
this install as `dagu` (set `TXE_DAGU_LINK_DIR` for another directory). If a `dagu` the installer
did not create is already there, it is left alone and named in the output; run
`~/.local/share/txe-dagu/bin/dagu` instead. The installer also says when the link's directory is
not on your PATH.

A job script can read Linear through the Orca CLI without a Linear key. A job's Linear target check
is different, and needs one. The skill sets out both: `txe/skill/SKILL.md`, "Linear: the target check
and your script are two things".

Once the hub knows the machine (`dagu txe machine create`, run by a signed-in person of the
owner), install its periodic resource check on the hub. The hub schedules
that check, and this worker runs it.

```sh
~/.local/share/txe-dagu/bin/dagu txe hub install --dry-run   # shows what would change
~/.local/share/txe-dagu/bin/dagu txe hub install
```

Run it again after an upgrade. It rewrites the hub's copy only when the rendered DAG differs.
Version 2 of that DAG declares `hist_retention_days: 36500`, so its runs are kept with their logs
rather than getting Dagu's 30-day default; a hub copy at version 1 declares nothing until it is
installed again.

The installer manages that DAG: it restores its own rendered spec, so do not edit the hub's copy.

It also has limits. Installs from this machine's TXE home run one at a time. The lock does not
cover a copy of the home on another machine, or another API client writing the DAG.

After it creates or updates the DAG, the installer reads it back. That catches a different write
landing after the installer's own write: the install then reports an error. An edit landing between
the installer's first read and its write is overwritten without notice, because the hub's spec API
has no conditional write.

Keep one owner for installs and updates of this machine's hub DAG. Nothing here prevents
conflicting writes atomically.

## Machine credential

When the hub verifies its workers (`coordinator.auth`), the worker must present this machine's own
credential. Enrolment happens after the first install, because `dagu txe enrol` reads `machine.json`,
and after `dagu txe machine create`, because the hub must know the machine:

```sh
dagu txe enrol --client-id <this machine's worker client> --wait 15m   # a person of the owner signs in;
                                                                       # a person approves in the hub
txe/worker/install.sh --tag <the installed tag>                        # the worker agent now passes it
txe/worker/status.sh                                                   # shows the credential it passes
```

The install uses `--credential-file <absolute path>` if given, or else `worker-credential.json` in
the TXE home, where enrol writes it, when that file exists. With neither, the worker agent is
exactly that of an unenrolled machine.

Before anything is written, the install checks the credential and refuses it, rather than
installing without it, when:
- it is not an absolute path to a regular file, or it is a symlink;
- it is not owned by you, or not mode 0600 or tighter;
- its directory is not yours alone, or not writable: the worker saves rotated tokens and its lock
  file there;
- it does not hold exactly the machine credential's fields, with class `worker`;
- it is another machine's.

After building, the install also has the new binary load the credential exactly as the worker will
(`dagu txe enrol check`), and stops if it cannot. A tag from before TXE-4366 has no such check,
so an enrolled machine needs a tag that includes it.

The agent gets the file's path only, in `DAGU_WORKER_AUTH_CREDENTIAL_FILE`. No token is in the plist,
an argument or a log. The install never reads the token beyond checking that it is present.

To roll back to a worker that presents no credential, install again with `--no-credential`. It
writes the worker agent of an unenrolled machine and keeps `worker-credential.json` where it is;
the next install without `--no-credential` passes it again. Do not delete the credential to roll
back: it cannot be recreated without enrolling again. Revoking the enrolment in the hub does not
change what the agent passes either. The installer still finds the file, and the worker then
presents a revoked credential and is refused; the coordinator decides that, not the install.

## Credential watch

Every install also runs the credential-expiry watch (TXE-7233), `bin/credential-watch.py`: the
launchd agent `com.txe.dagu-credential-watch` on macOS, at load and hourly, and the timer
`txe-dagu-credential-watch.timer` on Linux, a minute after it starts and hourly after each run.
It reads the expiry of every credential the worker and tunnel use under the TXE home: the tunnel
kubeconfig's tokens and inline client certificates, and the refresh token of every
`*-credential.json`, and the worker's credential wherever `--credential-file` put it. It posts to the alert webhook 7 days before one expires, and again after it
has. It repeats hourly while that holds, and posts once when it clears. A credential with no expiry
never posts. A credential whose expiry it cannot read posts, because it cannot see it: an exec
plugin, a certificate file, an unreadable file, or a JWT whose `exp` is not a number. An opaque
(non-JWT) token is shown as of unknown lifetime and does not post: its lifetime is the provider's,
and nothing on the machine could clear the post. Only
delivered posts are recorded in `credential-watch/state.json`, so a failed post is retried on the
next run. Its output goes to `logs/credential-watch.log`, bounded at 1 MiB with 3 backups.

The webhook is a Mattermost incoming webhook; its URL is a secret. The install takes the file from
`--alert-webhook-file <absolute path>`. Without that flag it keeps the file the installed watch
already uses, or falls back to `alert-webhook.url` in the TXE home. The file must be yours, a
regular file, mode 0600 or tighter, and hold a well-formed `https://` URL: printable ASCII only,
with a host and no user credentials. The install and the watch apply the same check
(`credential-watch.py --check-webhook FILE`), so a malformed URL is refused before any post. No
message names any part of the URL: a refused URL, or a post that fails, is reported by the class
of defect or failure alone (TXE-7313). With no file, the install is
refused before anything is built, because a machine whose credentials can expire unseen should not
be installed. The one exception is a machine on the worker channel with no credential yet, which
starts no agent. The agent or unit gets the file's path, never the URL.

The watch runs under the `python3` the install found on `PATH`, written into the agent or unit as
an absolute path. On a Mac with no other Python that is Apple's `/usr/bin/python3`, which is
supported. The watch checks the webhook's certificate against that interpreter's default trust
store, and the agent and units set no TLS environment. Apple's `/usr/bin/python3` (LibreSSL)
ignores `SSL_CERT_FILE` and `SSL_CERT_DIR`, so the tests hand their webhook's CA to the watch
through a hidden `--ca-file`. The TLS tests run under each interpreter an install can select here
(TXE-7321).

On Linux the install runs the watch once and fails if that run fails. On macOS `status.sh` shows
the last run's exit code. The agent's label is the one TXE-7226's hand-installed agent used, so an
install replaces that agent and keeps its webhook file.

## Upgrade

Use the same tag as the server image: server and worker must run the same version.

```sh
txe/worker/install.sh --tag txe-v<next>
```

Upgrade while no job is running, because restarting the worker ends its running tasks.

## Limits

- **Sleep or offline.** Once the service has noticed the worker is gone, a run that comes due waits
  in the service's queue, and further ticks of that job are skipped until the worker reconnects. A
  run handed to the worker just before it went away is different. If no worker claims its task
  within 90 seconds, the task expires. A claim that is never confirmed is released after about 90
  seconds, and the task then expires after another 90 seconds if nobody claims it. Once the hand-out
  is 10 minutes old, the service's next check (every 45 seconds) marks the run failed with the
  reason "not dispatched". Nothing ran, so start it again. There is no guarantee that queued work
  survives hours offline.
- **Tunnel drop.** If the tunnel is down for more than 90 seconds, the worker cancels any task it
  is running. launchd restarts the tunnel within seconds when kubectl exits, as it does after a
  Pod replacement or a lost connection. kubectl can also keep running while every new stream
  through it fails ("error creating error stream ... Timeout occurred" in `tunnel.log`); launchd
  sees nothing wrong then (TXE-5369). The supervisor checks every 30 seconds that a new stream
  works (the health endpoint, or the coordinator's HTTP/2 reply) and reads `worker.log`: the
  heartbeat's `Heartbeat send failed` lines, and the coordinator client's `CoordinatorCli
  connection recovered` line, which it logs on the first successful call after any failure
  (successes are otherwise silent). When no new stream has worked, and the worker has logged
  heartbeat failures with no recovery or `Starting worker` line in between, for 90 seconds
  (doubled for each replacement in the last hour, at most 10 minutes), it ends kubectl and launchd
  starts a fresh one. It never replaces a forward while a new stream works. While new streams fail
  but the worker's existing connection still works (no heartbeat failure, or a recovery within 90
  seconds), or `worker.log` cannot be read, it waits, but only for 5 minutes (`--streams-only-after`,
  doubled for each replacement in the last hour, at most 10 minutes): after that nothing new reaches
  the hub through the forward (`dagu txe` commands, the UI), so it is replaced anyway, which also
  cuts the worker's stream (TXE-6144: 09:16-09:29Z on 2026-11-07). A hub that stops answering entirely for over 90 seconds also meets the condition:
  the forward is then replaced once, and launchd waits up to 5 seconds (its `ThrottleInterval`)
  before the new one starts. `status.sh` prints the supervisor's latest line.
- **Credential expiry.** The tunnel credential expires after 14 days (`status.sh` shows when;
  the credential watch pages 7 days before). Rerun `tunnel-credential.sh` before then: it revokes
  the previous token once the new one is in place.
- **Spot node replacement.** The service Pod is rescheduled against the same volume. Runs wait
  until it is back.
- **No high availability.** There is one service Pod and one worker.

## Stop

```sh
txe/worker/stop.sh
```

This stops every agent the install loaded: the worker, the tunnel and the credential watch. All data
is kept.

## Linux (systemd)

`install-systemd.sh` is the Linux counterpart of `install.sh` (TXE-4715). It takes the same flags
(`--tag`, `--owner-id`, `--credential-file`, `--no-credential`, `--alert-webhook-file`) and keeps
the same TXE home, `machine.json`, machine-credential and webhook rules. Instead of launchd agents
it writes these **systemd user** units into `~/.config/systemd/user` and starts them:

| Unit | What it runs |
|---|---|
| `txe-dagu-tunnel.service` | the same `kubectl port-forward` as `com.txe.dagu.tunnel`, without its supervisor: systemd restarts it only when kubectl exits |
| `txe-dagu-worker.service` | the same `dagu worker` as `com.txe.dagu.worker`; once enrolled, it gets the credential file's path in `DAGU_WORKER_AUTH_CREDENTIAL_FILE`, never its contents |
| `txe-dagu-credential-watch.timer`, `.service` | the same credential watch as `com.txe.dagu-credential-watch`: a oneshot service its timer starts hourly |

Each unit runs its program under `bin/logpipe.py`, as the macOS agents do, so both logs are bounded
with the same limits (TXE-5408).

```sh
txe/worker/tunnel-credential.sh --txe-repo <txe clone> --expect-server <url>   # needs cluster access
txe/worker/install-systemd.sh --tag txe-v2.18.2-<n> --owner-id own_...   # first install
dagu txe enrol --client-id <this machine's worker client> --wait 15m    # then, as on macOS
txe/worker/install-systemd.sh --tag txe-v2.18.2-<n>                      # the worker now passes it
txe/worker/uninstall-systemd.sh            # stop and remove every unit; the TXE home is kept
txe/worker/uninstall-systemd.sh --purge    # and delete the TXE home (irreversible)
```

- **Tested on** Ubuntu 24.04 arm64, in an isolated OrbStack machine with no host file sharing
  (2026-10-20). That run used a local hub in enforce mode: an enrolled worker ran its pinned DAG,
  and uninstall removed the units and kept `machine.json` and the credential. Other distributions
  with systemd user instances should work but are not claimed.
- **The bounded logs were tested on** Ubuntu 24.04 arm64 with systemd 255 and Python 3.12, in a
  container with no network (2026-11-06): an upgrade from the earlier units while a step was
  running, then stops, crashes and restarts, with a worker that got its tasks from a hub on the
  container's own loopback. `TXE_DAGU_SYSTEMD_LIFECYCLE=1 go test ./txe/worker -run
  TestSystemdLifecycle` repeats the unit's part of it; it installs and starts units of its own
  in your systemd manager, so run it in a disposable machine.
- **Lingering:** user units stop at logout unless lingering is on (`loginctl enable-linger <user>`,
  which may need an administrator). The install reports which.
- **Logs:** `$TXE_DAGU_HOME/logs/{tunnel,worker}.log`, each kept bounded by `bin/logpipe.py`:
  `worker.log` is rotated at 64 MiB with the newest 10 rotated files kept, `tunnel.log` at 8 MiB
  with 5, compressed, as `<name>.log.<utc stamp>.gz`. Nothing else is ever deleted. A log that an
  install from before TXE-5408 left, which systemd appended to without a limit, is moved whole to
  `<name>.legacy-<utc stamp>.log` when its unit next starts, and stays until you remove it. The
  wrapper's own diagnostics are in `<name>.logpipe.log` and one previous copy, 1 MiB each.
  `python3` must be on the installing shell's PATH; the unit runs that interpreter by its
  absolute path.
- **The journal** (`journalctl --user -u txe-dagu-worker.service`) holds what systemd says about
  a unit, and the wrapper's own output if it cannot write its diagnostics or stops on an error.
  The worker's and kubectl's output is only in the files above.
- **Stopping** a unit sends SIGTERM to the wrapper alone, which passes it to the worker alone
  (`KillMode=mixed`), so the worker stops its running steps itself and each step gets its stop
  signal once. The worker has 90 seconds; then the wrapper kills it, and systemd kills whatever
  is left of the unit. Before TXE-5408 systemd signalled every process of the unit itself, and a
  step got SIGTERM from systemd as well as from the worker.
- Uninstalling does not revoke the machine's enrolment; revoke it in the hub.
