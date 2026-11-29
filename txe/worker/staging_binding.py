#!/usr/bin/env python3
"""Which cluster staging is, read from txehq/txe's staging contract (TXE-9007).

txehq/txe config/contracts/staging.yaml (TXE-8434) is the one binding of which cluster staging is:
its `cluster.context` is a role alias (each operator's kubeconfig maps it to the physical cluster)
and its `cluster.identity.uid` is the kube-system UID that cluster must answer with. This kit used
to copy that UID into lib.sh, so the 2026-11-26 move of staging left the copy pointing at the old
cluster (TXE-9003). It now reads the contract itself, and holds no UID and no physical context name.

    staging_binding.py TXE_REPO

TXE_REPO is a local clone of txehq/txe, given explicitly. The URL its origin fetches from, after
any url.*.insteadOf rewrite (`git ls-remote --get-url origin`), must be github.com/txehq/txe. The
remote's main is then fetched from that verified URL (not through the remote's name) into a ref
only this run writes (refs/txe-dagu/staging-binding/<pid>, deleted again before the read returns),
with no FETCH_HEAD; the working tree, the index, every branch and every refs/remotes/* ref are left
as they were. The contract is read from the commit that fetch brought, by its id: never from
the working tree, never from what the clone already had, and never through a ref another fetch
could move. A fetch that fails is a refusal. Nothing from the clone is executed.

On success it prints one line, tab-separated: context, uid, namespace, the txe commit read, and
that commit's date (ISO 8601). Anything it cannot place is refused on stderr with exit 1:
a missing or second `cluster:` block, a key it reads that is missing, empty or given twice,
`applicable` other than true, a namespace other than kube-system, or a UID that is not a UUID.
"""
import os
import re
import subprocess
import sys

CONTRACT = "config/contracts/staging.yaml"

# The forms GitHub hands out for the repository, with or without ".git".
ORIGIN = re.compile(r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)txehq/txe(?:\.git)?/?$")

# `key:` or `key: value`, with an optional comment. As in YAML, a `#` starts a comment
# only after whitespace: `true#x` is the value `true#x`, which then fails its check;
# and a value never starts with `#`, so `cluster: # note` is a header with a comment.
_KEY = re.compile(r"^(?P<indent> *)(?P<key>[A-Za-z_][A-Za-z0-9_]*):(?:[ \t]+(?P<value>[^\s#].*?))?(?:[ \t]+#.*)?[ \t]*$")
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# A kubeconfig context name as the scripts pass it on: no whitespace, no tab, no quote.
_CONTEXT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@:-]*$")


class Refused(Exception):
    pass


def _scalar(raw, where):
    v = (raw or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        v = v[1:-1]
    if not v:
        raise Refused(f"{where} is empty")
    return v


def parse(text, source=CONTRACT):
    """(context, uid, namespace) from the contract's top-level `cluster:` block."""
    blocks = 0
    in_cluster = in_identity = False
    found = {}
    seen = set()

    def put(key, raw, n):
        if key in found:
            raise Refused(f"{source}:{n} cluster.{key} is given twice")
        found[key] = _scalar(raw, f"{source}:{n} cluster.{key}")

    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _KEY.match(line)
        if line[0] != " ":
            # Every top-level line of the contract is a plain `key:` line; anything
            # else (a quoted key, a document marker, a flow mapping) could hide a
            # second binding, so it is refused rather than skipped.
            if not m:
                raise Refused(f"{source}:{n} is a top-level line this reader cannot place")
            in_cluster = m.group("key") == "cluster"
            in_identity = False
            if in_cluster:
                blocks += 1
                if m.group("value"):
                    raise Refused(f"{source}:{n} cluster: carries a value; it must be a mapping")
            continue
        if not in_cluster:
            continue
        # Inside the cluster block every line is a `key: value` or a mapping header
        # at indent 2, or one of identity's keys at indent 4.
        if not m:
            raise Refused(f"{source}:{n} is a line of the cluster block this reader cannot place")
        indent, key, value = len(m.group("indent")), m.group("key"), m.group("value")
        if indent == 2:
            # A key given twice at this level (a second identity: mapping included)
            # is ambiguous, whichever copy a YAML reader would keep.
            if key in seen:
                raise Refused(f"{source}:{n} cluster.{key} is given twice")
            seen.add(key)
            in_identity = key == "identity"
            if in_identity and value:
                raise Refused(f"{source}:{n} cluster.identity carries a value; it must be a mapping")
            if key == "context":
                put("context", value, n)
        elif indent == 4 and in_identity:
            if key in ("applicable", "namespace", "uid"):
                put("identity." + key, value, n)
        else:
            raise Refused(f"{source}:{n} has indent {indent} in the cluster block; this reader places only 2, and 4 under identity")
    if blocks != 1:
        raise Refused(f"{source}: {blocks} top-level cluster blocks; exactly one is expected")
    missing = [k for k in ("context", "identity.applicable", "identity.namespace", "identity.uid") if k not in found]
    if missing:
        raise Refused(f"{source}: the cluster block lacks {', '.join('cluster.' + k for k in missing)}")
    context, uid, namespace = found["context"], found["identity.uid"], found["identity.namespace"]
    if found["identity.applicable"] != "true":
        raise Refused(f"{source}: cluster.identity.applicable is {found['identity.applicable']!r}, not true")
    if namespace != "kube-system":
        raise Refused(f"{source}: cluster.identity.namespace is {namespace!r}, not kube-system")
    if not _UUID.match(uid):
        raise Refused(f"{source}: cluster.identity.uid {uid!r} is not a UUID")
    if not _CONTEXT.match(context):
        raise Refused(f"{source}: cluster.context {context!r} is not a context name")
    return context, uid, namespace


def _git(repo, *args):
    p = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True, check=False)
    if p.returncode != 0:
        raise Refused(f"git {' '.join(args)} in {repo} failed ({p.returncode}): {p.stderr.strip()}")
    return p.stdout


def read(repo):
    """(context, uid, namespace, commit, date) from main, fetched now, of the txe clone at repo."""
    # The URL git fetches from, after every url.*.insteadOf rewrite, not the
    # configured spelling: a rewrite to another repository or a mirror is refused.
    try:
        url = _git(repo, "ls-remote", "--get-url", "origin").strip()
    except Refused as e:
        raise Refused(f"{repo} is not a txehq/txe clone with an origin remote: {e}") from None
    if not ORIGIN.match(url):
        raise Refused(f"{repo}: origin fetches from {url!r}, not github.com/txehq/txe")
    # git applies url.*.insteadOf once per resolution, so the URL fetched below would be
    # rewritten again if a rule matches it: the verified URL must be one no rule
    # rewrites, or the fetch would read from somewhere this check never saw.
    again = _git(repo, "ls-remote", "--get-url", url).strip()
    if again != url:
        raise Refused(f"{repo}: the verified URL {url!r} is rewritten again by url.*.insteadOf (to {again!r}); refusing")
    # The commit read is the one THIS run's fetch brought: main is fetched into a ref
    # only this run writes, and read from there. origin/main is not used, since another
    # fetch could move it between this run's fetch and its read, and a commit asked of
    # the remote before the fetch could be older than the one fetched.
    # It is fetched by the verified URL, not by the remote's name, so git has no remote
    # whose refs it could update (no refs/remotes/*, no remote HEAD); FETCH_HEAD is not
    # written, and no submodule is fetched: the clone's checkout and shared refs, and
    # those of its submodules, are left exactly as they were.
    own = f"refs/txe-dagu/staging-binding/{os.getpid()}"
    try:
        _git(repo, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
             "--", url, f"+refs/heads/main:{own}")
        commit = _git(repo, "rev-parse", "--verify", own + "^{commit}").strip()
    finally:
        subprocess.run(["git", "-C", repo, "update-ref", "-d", own], capture_output=True, check=False)
    date = _git(repo, "show", "-s", "--format=%cI", commit).strip()
    text = _git(repo, "show", f"{commit}:{CONTRACT}")
    context, uid, namespace = parse(text, f"txehq/txe@{commit[:12]}:{CONTRACT}")
    return context, uid, namespace, commit, date


def main(argv):
    if len(argv) != 2 or not argv[1]:
        print(f"usage: {argv[0]} TXE_REPO", file=sys.stderr)
        return 2
    try:
        fields = read(argv[1])
    except Refused as e:
        print(f"txe-dagu: staging binding refused: {e}", file=sys.stderr)
        return 1
    print("\t".join(fields))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
