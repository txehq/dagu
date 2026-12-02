#!/usr/bin/env python3
# Copyright (C) 2026 TXE
# SPDX-License-Identifier: GPL-3.0-or-later
"""Pin the I5 harness's binary tuple and write its manifest (TXE-7516).

The tuple is T2 (TXE-3401 root, msg_f64163e22ee5):
  W, C  the installed worker/CLI binary of the base B, copied read-only into the
        harness's own bin and hash-checked against the receipt's sha256;
  R     B's tag plus TXE-7514's commit(s), built from a `git archive` export;
  H     B's hub tag, built from a `git archive` export.
Nothing falls back to another tuple by itself. `closure` reports every package
A's commits change and whether it is inside the reviewer's dependency closure,
so a reviewer of the manifest can assess the delta. A change outside the reviewer
package sets "assessment_required", and the manifest carries it unchanged.

Usage:
  pin.py copy-installed --src F --dest F --expect-sha HEX --record F
                 [--role W/C|H|R|C0] [--receipt F --repo D]
  pin.py build   --repo D --base REF [--pick SHA..] --version V --workdir D --out F --record F
  pin.py closure --repo D --base REF --pick SHA.. --workdir D --record F
                 [--review-pkg ./internal/txe/review] [--main-pkg ./cmd]
  pin.py prompt  --reviewer-bin R --base-bin C [--worker-bin W] (--commit A [--repo D] | --prompt-file F)
                 --workdir D --record F
  pin.py manifest --out F --harness-dir D --record F.. [--extra NAME=JSONFILE..] [--repo D]

TXE-9486 adds the a_in_release mode, for a release that already carries A's prompt:
H, R and W/C are copies of one verified release artifact, each bound to its install
receipt (tag, commit, version, sha256), and the historical control C0 is a
different release's binary that only renders. `prompt --worker-bin W` requires R
and W to render A and C0 not to; the manifest step then writes a release_identity
block from the receipts and the repository. The prompt check compares rendered
text only: it is not evidence that the prompt caused any behaviour.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import io


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd, cwd=None, env=None, input_bytes=None):
    r = subprocess.run(cmd, cwd=cwd, env=env, input=input_bytes, capture_output=True)
    if r.returncode != 0:
        raise SystemExit(f"pin: {' '.join(cmd[:3])}… failed ({r.returncode}): {r.stderr.decode(errors='replace')[-2000:]}")
    return r.stdout


def go_build_info(binary):
    """`go version -m`: the Go version, main module, VCS settings and every dependency."""
    r = subprocess.run(["go", "version", "-m", binary], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else f"unavailable: {r.stderr.strip()}"


def write_record(path, rec):
    with open(path, "w") as f:
        json.dump(rec, f, indent=2, sort_keys=True)
        f.write("\n")


RECEIPT_FIELDS = (("tag", r"^txe-v\d+\.\d+\.\d+-\d+$"), ("commit", r"^[0-9a-f]{40}$"),
                  ("version", r"^\d+\.\d+\.\d+-txe\.\d+$"), ("sha256", r"^[0-9a-f]{64}$"))


def load_receipt(path, repo):
    """An install receipt (txe/worker/install.sh's schema), checked against the repository:
    the tag resolves to the receipt's commit, and the version is the one the tag means."""
    try:
        r = json.load(open(path))
    except (OSError, ValueError) as err:
        raise SystemExit(f"pin: receipt {path}: unreadable: {err}")
    if not isinstance(r, dict):
        raise SystemExit(f"pin: receipt {path}: not a JSON object")
    for k, pat in RECEIPT_FIELDS:
        if not isinstance(r.get(k), str) or not re.match(pat, r[k]):
            raise SystemExit(f"pin: receipt {path}: field {k} missing or malformed")
    tag_commit = run(["git", "-C", repo, "rev-parse", f"{r['tag']}^{{commit}}"]).decode().strip()
    if tag_commit != r["commit"]:
        raise SystemExit(f"pin: receipt {path}: tag {r['tag']} is {tag_commit[:12]} in {repo}, not {r['commit'][:12]}")
    # The whole version is derived from the tag, as install.sh derives it, and must be equal.
    tm = re.match(r"^txe-v(\d+\.\d+\.\d+)-(\d+)$", r["tag"])
    expected_version = f"{tm.group(1)}-txe.{tm.group(2)}"
    if r["version"] != expected_version:
        raise SystemExit(f"pin: receipt {path}: tag {r['tag']} means version {expected_version}, not {r['version']}")
    return r, sha256_file(path)


def version_flag(build_info, version):
    """The -X main.version=<version> flag (bare or single-quoted) in the build info's -ldflags, or None."""
    v = re.escape(version)
    pat = re.compile(r"-X (?:main\.version=" + v + r"(?=[\s\"']|$)|'main\.version=" + v + r"')")
    for line in build_info.splitlines():
        fields = line.strip().split("\t", 1)
        if len(fields) == 2 and fields[0] == "build" and fields[1].startswith("-ldflags="):
            m = pat.search(fields[1])
            if m:
                return m.group(0)
    return None


def vcs_revision(build_info):
    for line in build_info.splitlines():
        fields = line.strip().split("\t", 1)
        if len(fields) == 2 and fields[0] == "build" and fields[1].startswith("vcs.revision="):
            return fields[1].partition("=")[2]
    return None


def cmd_copy_installed(a):
    if a.receipt is None and a.role != "W/C":
        raise SystemExit(f"pin: role {a.role} needs --receipt: only W/C may be pinned without one")
    receipt = receipt_sha = None
    if a.receipt is not None:
        if not a.repo:
            raise SystemExit("pin: --receipt needs --repo, to resolve the receipt's tag")
        receipt, receipt_sha = load_receipt(a.receipt, a.repo)
        if receipt["sha256"] != a.expect_sha:
            raise SystemExit(f"pin: receipt {a.receipt} names sha256 {receipt['sha256']}, not --expect-sha {a.expect_sha}")
    if os.path.exists(a.dest):
        raise SystemExit(f"pin: {a.dest} exists; the harness bin is written once")
    before = sha256_file(a.src)
    if before != a.expect_sha:
        raise SystemExit(f"pin: {a.src} hashes to {before}, not the receipt's {a.expect_sha}; nothing copied")
    flag = rev = None
    if receipt is not None:
        # Checked on the source before anything is copied; the copy's own build info is recorded below.
        src_info = go_build_info(a.src)
        flag, rev = version_flag(src_info, receipt["version"]), vcs_revision(src_info)
        problems = []
        if flag is None:
            problems.append(f"its build info records no -X main.version={receipt['version']} in -ldflags")
        if rev is not None and rev != receipt["commit"]:
            problems.append(f"its build info's vcs.revision {rev[:12]} is not the receipt's commit {receipt['commit'][:12]}")
        if problems:
            raise SystemExit(f"pin: {a.src} does not match receipt {a.receipt}: " + "; ".join(problems) + "; nothing copied")
    # Read-only on the source: open for reading, write a new file we own.
    os.makedirs(os.path.dirname(os.path.abspath(a.dest)), exist_ok=True)
    with open(a.src, "rb") as src, open(a.dest, "xb") as dst:
        shutil.copyfileobj(src, dst)
    os.chmod(a.dest, 0o555)
    after_src, copied = sha256_file(a.src), sha256_file(a.dest)
    if not (before == after_src == copied):
        raise SystemExit(f"pin: hashes changed during the copy (src {before}->{after_src}, copy {copied})")
    rec = {"role": a.role, "method": "read-only copy of the installed binary",
           "source_path": a.src, "path": os.path.abspath(a.dest), "sha256": copied,
           "receipt_sha256": a.expect_sha, "build_info": go_build_info(a.dest), "receipt": None}
    if receipt is not None:
        # With no vcs.revision the source commit rests on the trusted receipt and the
        # tag's resolution in the repository: nothing in the binary names the commit.
        rec.update({"receipt": {"path": os.path.abspath(a.receipt), "sha256": receipt_sha, "tag": receipt["tag"],
                                "commit": receipt["commit"], "version": receipt["version"]},
                    "version_flag": flag, "vcs_revision": rev,
                    "commit_evidence": "vcs+receipt+tag" if rev is not None else "receipt+tag"})
    write_record(a.record, rec)
    print(f"pin: copied {os.path.basename(a.src)} as {a.role} sha256 {copied}")
    return 0


def export(repo, base, picks, dest):
    """B's tree from `git archive`, with each pick's diff applied in order."""
    if os.path.exists(dest):
        raise SystemExit(f"pin: {dest} exists; use a fresh workdir")
    os.makedirs(dest)
    base_commit = run(["git", "-C", repo, "rev-parse", f"{base}^{{commit}}"]).decode().strip()
    with tarfile.open(fileobj=io.BytesIO(run(["git", "-C", repo, "archive", base_commit]))) as t:
        # The archive is our own repository's; the filter exists from Python 3.12.
        if hasattr(tarfile, "data_filter"):
            t.extractall(dest, filter="data")
        else:
            t.extractall(dest)
    applied = []
    for p in picks:
        commit = run(["git", "-C", repo, "rev-parse", f"{p}^{{commit}}"]).decode().strip()
        parents = run(["git", "-C", repo, "rev-list", "--parents", "-n1", commit]).decode().split()[1:]
        if len(parents) != 1:
            raise SystemExit(f"pin: {commit} has {len(parents)} parents; pick the change's own commits")
        patch = run(["git", "-C", repo, "diff", "--binary", parents[0], commit])
        run(["git", "apply", "--whitespace=nowarn", "-"], cwd=dest, input_bytes=patch)
        applied.append(commit)
    return base_commit, applied


def tree_digest(root):
    """sha256 over every exported file's path and bytes, in path order."""
    h = hashlib.sha256()
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(files):
            p = os.path.join(d, name)
            h.update(os.path.relpath(p, root).encode() + b"\0")
            h.update(sha256_file(p).encode() + b"\n")
    return h.hexdigest()


def cmd_build(a):
    src = os.path.join(a.workdir, "src")
    base_commit, applied = export(a.repo, a.base, a.pick, src)
    env = dict(os.environ, GOFLAGS="-mod=readonly")
    run(["go", "build", "-ldflags", f"-X 'main.version={a.version}'", "-o", os.path.abspath(a.out), a.main_pkg],
        cwd=src, env=env)
    write_record(a.record, {"role": a.role, "method": "git archive + applied picks + go build",
                            "base": a.base, "base_commit": base_commit, "picks": applied,
                            "source_tree_sha256": tree_digest(src), "version": a.version,
                            "go": run(["go", "version"], cwd=src).decode().strip(),
                            "path": os.path.abspath(a.out), "sha256": sha256_file(a.out),
                            "build_info": go_build_info(a.out)})
    print(f"pin: built {a.role} sha256 {sha256_file(a.out)}")
    return 0


def go_list_deps(src, pkg):
    out = run(["go", "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}} {{.Dir}}{{end}}", pkg], cwd=src,
              env=dict(os.environ, GOFLAGS="-mod=readonly"))
    deps = {}
    # go list reports resolved directories (/private/var/... on macOS for /var/...).
    root = os.path.realpath(src)
    for line in out.decode().splitlines():
        if line.strip():
            ip, _, d = line.partition(" ")
            deps[os.path.relpath(os.path.realpath(d), root)] = ip
    return deps


def cmd_closure(a):
    src = os.path.join(a.workdir, "src")
    base_commit, applied = export(a.repo, a.base, a.pick, src)
    changed = []
    for c in applied:
        parent = run(["git", "-C", a.repo, "rev-parse", f"{c}^"]).decode().strip()
        changed += run(["git", "-C", a.repo, "diff", "--name-only", parent, c]).decode().split()
    changed = sorted(set(changed))
    review = go_list_deps(src, a.review_pkg)
    main = go_list_deps(src, a.main_pkg)
    review_dir = os.path.normpath(a.review_pkg)
    rows, outside = [], []
    for f in changed:
        d = os.path.dirname(f) or "."
        is_test = f.endswith("_test.go")
        row = {"file": f, "test_only": is_test,
               "in_reviewer_closure": d in review, "in_binary": d in main,
               "package": review.get(d) or main.get(d)}
        rows.append(row)
        # Strict on purpose: an embedded prompt or a registry change also alters the
        # reviewer, so anything but the reviewer package's own files is assessed.
        if not is_test and os.path.normpath(d) != review_dir:
            outside.append(f)
    write_record(a.record, {"base": a.base, "base_commit": base_commit, "picks": applied,
                            "changed": rows, "outside_reviewer_package": outside,
                            "assessment_required": bool(outside),
                            "note": "A non-empty outside_reviewer_package is returned for assessment; "
                                    "the harness does not switch tuples by itself (root ruling D2)."})
    print(f"pin: {len(changed)} changed file(s); {len(outside)} outside the reviewer package")
    return 0


PROMPT_LINE = re.compile(r'^\s+prompt: (".*")\s*$')
RENDER_MACHINE = "mch_01M00000000000000000000000"  # synthetic: render never contacts a hub


def rendered_prompt(binary, workdir, label):
    """The agent prompt `txe review render` (local only) writes into the reviewer DAG."""
    root = os.path.join(workdir, label)
    for d in ("home", "dagu-home", "state", "out", "txe-home"):
        os.makedirs(os.path.join(root, d))
    env = {"PATH": "/usr/bin:/bin", "HOME": os.path.join(root, "home")}
    run([binary, "txe", "review", "render", "--machine", RENDER_MACHINE, "--state-dir", os.path.join(root, "state"),
         "--out-dir", os.path.join(root, "out"), "--schedule", "0 4 1 1 *", "--agent-model", "claude-opus-5-5",
         "--review-command", binary + " txe review", "--txe-home", os.path.join(root, "txe-home"),
         "--dagu-home", os.path.join(root, "dagu-home")], env=env)
    dags = [f for f in os.listdir(os.path.join(root, "out")) if f.startswith("txe-reviewer-") and f.endswith(".yaml")]
    if len(dags) != 1:
        raise SystemExit(f"pin: {label} rendered {len(dags)} reviewer DAGs, want 1")
    found = [PROMPT_LINE.match(line) for line in open(os.path.join(root, "out", dags[0]))]
    found = [m for m in found if m]
    if len(found) != 1:
        raise SystemExit(f"pin: {label}'s reviewer DAG has {len(found)} prompt lines, want 1")
    text = json.loads(found[0].group(1))
    return hashlib.sha256(text.encode()).hexdigest()


def normalized_prompt_sha256(raw):
    # RenderDAGs embeds strings.TrimSpace(unixLines(prompt.md)); Go's TrimSpace and
    # Python's strip agree on the whitespace prompt.md can hold.
    return hashlib.sha256(raw.decode().replace("\r\n", "\n").strip().encode()).hexdigest()


def cmd_prompt(a):
    """install_differs: R renders the pinned prompt and the install binary C does not (A is not yet released).
    a_in_release: R and the release worker W both render it; the historical control C0 does not.
    Either way this compares rendered text only; it is not evidence that the prompt caused any behaviour."""
    if a.prompt_file:
        raw = open(a.prompt_file, "rb").read()
        source = {"prompt_file": os.path.abspath(a.prompt_file)}
    else:
        raw = run(["git", "-C", a.repo, "show", f"{a.commit}:txe/reviewer/prompt.md"])
        source = {"repo_commit": run(["git", "-C", a.repo, "rev-parse", f"{a.commit}^{{commit}}"]).decode().strip()}
    expected = normalized_prompt_sha256(raw)
    os.makedirs(a.workdir, exist_ok=False)
    r = rendered_prompt(a.reviewer_bin, a.workdir, "reviewer")
    c = rendered_prompt(a.base_bin, a.workdir, "base")
    w = rendered_prompt(a.worker_bin, a.workdir, "worker") if a.worker_bin else None
    mode = "a_in_release" if a.worker_bin else "install_differs"
    ok = r == expected and c != expected and (w is None or w == expected)
    rec = {"role": "prompt", "ok": ok, "mode": mode, "expected_rendered_sha256": expected,
           "prompt_file_sha256": hashlib.sha256(raw).hexdigest(), **source,
           "reviewer": {"binary": os.path.abspath(a.reviewer_bin), "binary_sha256": sha256_file(a.reviewer_bin),
                        "rendered_prompt_sha256": r},
           "base": {"binary": os.path.abspath(a.base_bin), "binary_sha256": sha256_file(a.base_bin),
                    "rendered_prompt_sha256": c}}
    if w is not None:
        rec["worker"] = {"binary": os.path.abspath(a.worker_bin), "binary_sha256": sha256_file(a.worker_bin),
                         "rendered_prompt_sha256": w}
    write_record(a.record, rec)
    if not ok:
        why = ("R does not render the pinned prompt" if r != expected else
               "C renders the same prompt as R" if c == expected else
               "W (the release worker) does not render the pinned prompt")
        print(f"pin: prompt check failed: {why}")
        return 2
    print(f"pin: ({mode}) R renders the pinned prompt {expected[:12]}; "
          + ("W renders it too; " if w is not None else "") + f"C renders {c[:12]}")
    return 0


def release_identity(repo, prompt, records):
    """a_in_release: H, R and W/C are one release commit that contains A's prompt, C0 is a different
    commit that does not, and the prompt record was made with exactly these binaries."""
    if not repo:
        raise SystemExit("pin: an a_in_release manifest needs --repo, to check the receipts' commits")
    by_role, errs = {}, []
    for rec in records.values():
        role = rec.get("role")
        if role in ("H", "R", "W/C", "C0"):
            if role in by_role:
                errs.append(f"two records for role {role}")
            by_role[role] = rec
    for role in ("H", "R", "W/C", "C0"):
        rec = by_role.get(role)
        if rec is None:
            errs.append(f"no record for role {role}")
        elif not isinstance(rec.get("receipt"), dict):
            errs.append(f"the {role} record carries no install receipt")
    if errs:
        raise SystemExit("pin: release identity: " + "; ".join(errs))
    release = {by_role[x]["receipt"]["commit"] for x in ("H", "R", "W/C")}
    if len(release) != 1:
        errs.append("the H, R and W/C receipts name different commits")
    commit = by_role["W/C"]["receipt"]["commit"]
    control = by_role["C0"]["receipt"]["commit"]
    expected = prompt.get("expected_rendered_sha256")
    release_prompt = normalized_prompt_sha256(run(["git", "-C", repo, "show", f"{commit}:txe/reviewer/prompt.md"]))
    if release_prompt != expected:
        errs.append(f"the release commit {commit[:12]} does not contain the pinned prompt")
    control_prompt = None
    if control == commit:
        errs.append("C0's commit is the release commit")
    else:
        control_prompt = normalized_prompt_sha256(run(["git", "-C", repo, "show", f"{control}:txe/reviewer/prompt.md"]))
        if control_prompt == expected:
            errs.append(f"C0's commit {control[:12]} contains the pinned prompt too")
    for part, role in (("reviewer", "R"), ("worker", "W/C"), ("base", "C0")):
        if (prompt.get(part) or {}).get("binary_sha256") != by_role[role].get("sha256"):
            errs.append(f"the prompt record's {part} is not the {role} record's binary")
    if errs:
        raise SystemExit("pin: release identity: " + "; ".join(errs))
    evidence = ("vcs+receipt+tag" if all(by_role[x].get("commit_evidence") == "vcs+receipt+tag"
                                         for x in ("H", "R", "W/C", "C0")) else "receipt+tag")
    wc, c0 = by_role["W/C"]["receipt"], by_role["C0"]["receipt"]
    return {"mode": "a_in_release", "release_commit": commit, "release_tag": wc["tag"], "release_version": wc["version"],
            "control_commit": control, "control_tag": c0["tag"], "control_version": c0["version"],
            "release_prompt_sha256": release_prompt, "control_prompt_sha256": control_prompt,
            "binaries": {role: by_role[role]["sha256"] for role in ("H", "R", "W/C", "C0")},
            "commit_evidence": evidence}


def cmd_manifest(a):
    if os.path.exists(a.out):
        raise SystemExit(f"pin: {a.out} exists; a manifest is written once")
    harness = {}
    for name in sorted(os.listdir(a.harness_dir)):
        p = os.path.join(a.harness_dir, name)
        if os.path.isfile(p):
            harness[name] = {"path": os.path.abspath(p), "sha256": sha256_file(p)}
    binaries, records = {}, {}
    for r in a.record:
        rec = json.load(open(r))
        records[os.path.basename(r)] = rec
        if "path" in rec and "sha256" in rec:
            binaries[rec.get("role", os.path.basename(r))] = {"path": rec["path"], "sha256": rec["sha256"]}
    extra = {}
    for e in a.extra:
        name, _, path = e.partition("=")
        extra[name] = json.load(open(path))
    m = {"schema": 1, "ticket": "TXE-7516", "binaries": binaries, "harness_files": harness,
         "records": records, **extra}
    prompt = extra.get("prompt")
    if isinstance(prompt, dict) and prompt.get("mode") == "a_in_release":
        m["release_identity"] = release_identity(a.repo, prompt, records)
    with open(a.out, "x") as f:
        json.dump(m, f, indent=2, sort_keys=True)
        f.write("\n")
    os.chmod(a.out, 0o444)
    print(f"pin: manifest {a.out} sha256 {sha256_file(a.out)}")
    return 0


def main(argv):
    p = argparse.ArgumentParser(prog="pin.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("copy-installed")
    for f in ("--src", "--dest", "--expect-sha", "--record"):
        c.add_argument(f, required=True)
    c.add_argument("--role", default="W/C", choices=("W/C", "H", "R", "C0"))
    c.add_argument("--receipt", help="the binary's install receipt: tag, commit, version, sha256")
    c.add_argument("--repo", help="the repository the receipt's tag resolves in")
    b = sub.add_parser("build")
    for f in ("--repo", "--base", "--version", "--workdir", "--out", "--record"):
        b.add_argument(f, required=True)
    b.add_argument("--pick", action="append", default=[])
    b.add_argument("--role", default="R")
    b.add_argument("--main-pkg", default="./cmd")
    k = sub.add_parser("closure")
    for f in ("--repo", "--base", "--workdir", "--record"):
        k.add_argument(f, required=True)
    k.add_argument("--pick", action="append", default=[])
    k.add_argument("--review-pkg", default="./internal/txe/review")
    k.add_argument("--main-pkg", default="./cmd")
    q = sub.add_parser("prompt")
    for f in ("--reviewer-bin", "--base-bin", "--workdir", "--record"):
        q.add_argument(f, required=True)
    q.add_argument("--prompt-file")
    q.add_argument("--repo", default=".")
    q.add_argument("--commit")
    q.add_argument("--worker-bin", help="a_in_release mode: the release worker W, which must render A too")
    m = sub.add_parser("manifest")
    m.add_argument("--out", required=True)
    m.add_argument("--harness-dir", required=True)
    m.add_argument("--record", action="append", default=[])
    m.add_argument("--extra", action="append", default=[])
    m.add_argument("--repo", help="a_in_release: the repository the receipts' commits are read from")
    a = p.parse_args(argv)
    if a.cmd == "prompt" and not (a.prompt_file or a.commit):
        raise SystemExit("pin: prompt needs --prompt-file or --commit")
    return {"copy-installed": cmd_copy_installed, "build": cmd_build, "closure": cmd_closure,
            "prompt": cmd_prompt, "manifest": cmd_manifest}[a.cmd](a)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
