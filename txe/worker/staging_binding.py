#!/usr/bin/env python3
"""Which cluster staging is, read from txehq/txe's staging contract (TXE-9007).

txehq/txe config/contracts/staging.yaml (TXE-8434) is the one binding of which cluster staging is:
its `cluster.context` is a role alias (each operator's kubeconfig maps it to the physical cluster)
and its `cluster.identity.uid` is the kube-system UID that cluster must answer with. This kit used
to copy that UID into lib.sh, so the 2026-11-26 move of staging left the copy pointing at the old
cluster (TXE-9003). It now reads the contract itself, and holds no UID and no physical context name.

    staging_binding.py TXE_REPO

TXE_REPO is a local clone of txehq/txe, given explicitly. Its configured `remote.origin.url` must
name github.com/txehq/txe. The clone's remote-tracking ref is brought up to date first
(`git fetch origin +refs/heads/main:refs/remotes/origin/main`, a ref update only; the working tree,
the index and every branch are left alone), and the contract is read from that exact commit, never
from the working tree. A fetch that fails is a refusal, never a fall-back to the ref already there.
Nothing from the clone is executed. The fetch itself follows the operator's own git configuration
for that remote, as every git command in that clone does.

On success it prints one line, tab-separated: context, uid, namespace, the txe commit read, and
that commit's date (ISO 8601). Anything it cannot place is refused on stderr with exit 1:
a missing or second `cluster:` block, a key it reads that is missing, empty or given twice,
`applicable` other than true, a namespace other than kube-system, or a UID that is not a UUID.
"""
import re
import subprocess
import sys

CONTRACT = "config/contracts/staging.yaml"

# The forms GitHub hands out for the repository, with or without ".git".
ORIGIN = re.compile(r"^(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)txehq/txe(?:\.git)?/?$")

_KEY = re.compile(r"^(?P<indent> *)(?P<key>[A-Za-z_][A-Za-z0-9_]*):(?:\s+(?P<value>[^#]*?))?\s*(?:#.*)?$")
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

    def put(key, raw, n):
        if key in found:
            raise Refused(f"{source}:{n} cluster.{key} is given twice")
        found[key] = _scalar(raw, f"{source}:{n} cluster.{key}")

    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _KEY.match(line)
        if line[0] != " ":
            in_cluster = bool(m) and m.group("key") == "cluster"
            in_identity = False
            if in_cluster:
                blocks += 1
            continue
        if not in_cluster or not m:
            continue
        indent, key = len(m.group("indent")), m.group("key")
        if indent == 2:
            in_identity = key == "identity"
            if key == "context":
                put("context", m.group("value"), n)
        elif indent == 4 and in_identity and key in ("applicable", "namespace", "uid"):
            put("identity." + key, m.group("value"), n)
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
    """(context, uid, namespace, commit, date) from origin/main of the txe clone at repo."""
    try:
        url = _git(repo, "config", "--get", "remote.origin.url").strip()
    except Refused as e:
        raise Refused(f"{repo} is not a txehq/txe clone with an origin remote: {e}") from None
    if not ORIGIN.match(url):
        raise Refused(f"{repo}: remote.origin.url is {url!r}, not github.com/txehq/txe")
    _git(repo, "fetch", "--quiet", "--no-tags", "origin", "+refs/heads/main:refs/remotes/origin/main")
    commit = _git(repo, "rev-parse", "--verify", "refs/remotes/origin/main^{commit}").strip()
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
