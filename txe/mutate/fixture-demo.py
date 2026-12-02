#!/usr/bin/env python3
"""The TXE-7549 acceptance demonstration. Each step needs its own go-ahead; run one per call.

  fixture-demo.py sandboxed <evidence-dir> <image-id> [--deadline 300]
    Step 1. testdata/fixture's mutant runs Go's module-cache clean with the environment it is given,
    through the runner's real sandbox on this machine, against sentinel-only fake caches inside
    the demo's own directory (--no-seed: the real module cache is not read). Expected: runner
    exit 0, the mutant SURVIVED, the fake caches and sentinels unchanged.

  fixture-demo.py outer-negative <evidence-dir> <image-id> [--deadline 180]
    Step 2. Inside an OUTER container (no network, no capabilities, no mount but a read-only copy
    of txe/mutate, no Docker socket, no credentials), negative-in-outer.sh gives the runner a
    docker that leaks the caller's environment; the same mutant deletes the outer container's own
    fake cache and the runner inside must exit 3. Nothing runs on this machine but `docker run`.

<image-id> is an image already present locally, named by its immutable id (sha256:...); nothing
is pulled. The demo is the runner's EXTERNAL hard bound (the runner's own bounds are cooperative
and guarantee no exit time): the runner gets the deadline less a margin and less the allowance its
README tells a caller to add (EMERGENCY_CLEANUP_S + TERMINATION_MARGIN_S, 15 s), and the demo
waits for it until its own wait ends; past that the demo stops the runner (SIGTERM, then SIGKILL)
and force-removes the containers that were recorded as started (docker's --cidfile, outside every
mount), each only when docker reports that container's own name and owner token, drawing on
EMERGENCY_CLEANUP_S (10 s) more. The demo's own file steps (state reads, logs, removing its root)
have no deadline either: the demo guarantees no exit time of its own. SIGTERM, SIGINT or SIGHUP to
the demo do the same. The sandboxed step refuses to start a runner with less
than MIN_RUNNER_S (20 s); see that constant for the arithmetic: in practice --deadline 60 or more.

The demo writes only inside one directory it creates exclusively (mkdtemp) and stamps with a
random token; it removes that directory only when the token and the directory's identity
(device, inode, birth time) still match, and keeps it as evidence after any unexpected result.
Logs and reports go to <evidence-dir>.

Exit 0 when the step showed the expected result; 1 otherwise; 2 refused.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("mutate_sandboxed", HERE / "mutate-sandboxed.py")
ms = importlib.util.module_from_spec(_spec)
sys.modules["mutate_sandboxed"] = ms
_spec.loader.exec_module(ms)

OUTER_PREFIX = "txe-7549-outer"
SENTINEL_TEXT = "TXE-7549 fixture sentinel\n"
# The least --deadline the sandboxed step hands the runner. The runner gets
# int(D - preflight - min(45, D/3) - 15), the preflight (image inspect, mkdtemp, the fixture copy)
# included, so for D < 135 the step needs D >= 1.5 * (MIN_RUNNER_S + 15 + preflight): 52.5 s plus
# 1.5 times the preflight; with up to 5 s of preflight, D >= 60. A runner deadline of 20 s leaves its
# runs 20 - 20/3 = 13.3 s for the baseline, the mutant and the final baseline: enough for the
# dependency-free fixture under the fake docker the tests use; a real image is not measured here
# (the step's default --deadline is 300).
MIN_RUNNER_S = 20


class Demo:
    def __init__(self, args, end: float):
        self.args = args
        self.end = end
        self.margin = min(45.0, args.deadline / 3)
        self.evidence = args.evidence
        self.log_path = self.evidence / f"{args.step}.log"
        self.root: ms.WorkDir | None = None
        self.cleanup: list[str] = []

    def say(self, msg: str) -> None:
        line = f"{time.strftime('%H:%M:%SZ', time.gmtime())} {msg}"
        print(line, flush=True)
        with open(self.log_path, "a") as f:
            f.write(line + "\n")

    def left(self) -> float:
        return self.end - time.monotonic()

    def fake_state(self, modcache: Path, gocache: Path) -> dict:
        out = {}
        for name, p in (("GOMODCACHE", modcache), ("GOMODCACHE/cache/download", modcache / "cache" / "download"),
                        ("GOCACHE", gocache)):
            out[name] = {"identity": ms.identity(p), "entries": ms.entries(p)}
        for name, p in (("GOMODCACHE sentinel", modcache / ms.SENTINEL), ("GOCACHE sentinel", gocache / ms.SENTINEL)):
            out[name] = {"identity": ms.identity(p), "sha256": ms.file_digest(p)}
        return out

    def wait_bounded(self, proc: subprocess.Popen, budget: float) -> int | None:
        """Wait for proc within budget seconds; past it, or on a signal, stop it and return None."""
        try:
            return proc.wait(timeout=max(budget, 0.1))
        except subprocess.TimeoutExpired:
            self.say(f"deadline: stopping pid {proc.pid}")
        except ms.Stopped as e:
            self.say(f"{e}: stopping pid {proc.pid}")
            self.stop(proc)
            raise
        self.stop(proc)
        return None

    def stop(self, proc: subprocess.Popen) -> None:
        if proc.poll() is not None:
            return
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=min(20.0, max(self.margin / 2, 1.0)))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

    # -- step 1
    def sandboxed(self) -> bool:
        root = self.root.path
        modcache = root / "fake-gopath" / "pkg" / "mod"
        gocache = root / "fake-gocache"
        (modcache / "cache" / "download" / "example.com").mkdir(parents=True)
        gocache.mkdir()
        (root / "work").mkdir()
        for d in (modcache, gocache):
            (d / ms.SENTINEL).write_text(SENTINEL_TEXT)
        shutil.copytree(HERE / "testdata" / "fixture", root / "fixture", symlinks=True)
        before = self.fake_state(modcache, gocache)
        self.say("fake caches before: " + json.dumps(before, default=str))
        # The runner's cooperative bounds end by its --deadline + EMERGENCY_CLEANUP_S plus the margin
        # its README tells a caller to add (TXE-8053): give it that much less than the wait below
        # (left - margin/2), which is the hard bound: past it the runner is stopped and swept.
        runner_deadline = int(self.left() - self.margin - ms.EMERGENCY_CLEANUP_S - ms.TERMINATION_MARGIN_S)
        if runner_deadline < MIN_RUNNER_S:
            raise ms.Stopped(f"only {runner_deadline}s left for the runner (it needs {MIN_RUNNER_S}s)")
        report = self.evidence / f"{self.args.step}.report.json"
        argv = [sys.executable, "-I", str(HERE / "mutate-sandboxed.py"), "--mutants", str(root / "fixture" / "mutants.json"),
                "--tree", str(root / "fixture"), "--shared-modcache", str(modcache), "--shared-gocache", str(gocache),
                "--workdir-root", str(root / "work"), "--image", self.args.image, *endpoint_flags(self.args),
                "--no-seed", "--memory", "2g", "--cpus", "2", "--pids", "512", "--timeout", "600",
                "--deadline", str(runner_deadline), "--report", str(report), "--", "go", "test", "-v", "./..."]
        self.say("runner: " + " ".join(argv))
        with open(self.evidence / f"{self.args.step}.runner.log", "wb") as out:
            proc = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT)
            rc = self.wait_bounded(proc, self.left() - self.margin / 2)
        after = self.fake_state(modcache, gocache)
        self.say("fake caches after: " + json.dumps(after, default=str))
        self.say(f"runner exit {rc} (expected 0)")
        outcome, tails = {}, {}
        try:
            results = json.loads(report.read_text())["results"]
            outcome = {r["name"]: r["outcome"] for r in results}
            tails = {r["name"]: r.get("output_tail", "") for r in results}
        except (OSError, ValueError, KeyError):
            pass
        self.say(f"outcomes {outcome}")
        mutant = "cleanup cleans the env module cache"
        survived = outcome.get(mutant) == "SURVIVED"
        # What the mutant did inside the sandbox, as the fixture test logged it (go test -v):
        # observed, not inferred. The baseline's line is the positive control.
        for name in ("baseline", mutant):
            lines = [ln.strip() for ln in tails.get(name, "").splitlines() if "cleanup" in ln.lower()]
            self.say(f"{name} reported: {lines}")
        cleaned = "cleanup returned: <nil>" in tails.get(mutant, "") and "exists=false" in tails.get(mutant, "")
        control = "exists=true" in tails.get("baseline", "")
        self.say(f"inside the sandbox: mutant's go clean returned nil and its GOMODCACHE is gone: {cleaned}; "
                 f"baseline's GOMODCACHE still there: {control}")
        return rc == 0 and survived and before == after and cleaned and control

    # -- step 2
    def outer_negative(self) -> bool:
        root = self.root.path
        runner_copy = root / "runner"
        runner_copy.mkdir()
        for name in ("mutate-sandboxed.py", "negative-in-outer.sh"):
            shutil.copy2(HERE / name, runner_copy / name)
        shutil.copytree(HERE / "testdata", runner_copy / "testdata", symlinks=True)
        fakehost = root / "fakehost"  # the outer container's only writable path (its root is read-only)
        fakehost.mkdir(mode=0o700)
        name = f"{OUTER_PREFIX}-{self.root.token[:12]}"
        cidfile = root / "outer.cid"  # outside the read-only mount's source
        # Through the pinned endpoint like every container (TXE-9403): the same literal flags as a
        # sandboxed run, including --read-only, --tmpfs /tmp and --user, with docker's configured
        # proxies cleared on the command line.
        spec = ms.RunSpec(name=name, cidfile=cidfile, owner_token=self.root.token, network="none", pids=512,
                          memory="2g", cpus="2", user=(os.getuid(), os.getgid()), workdir="/",
                          mounts=((runner_copy, "/runner", True), (fakehost, "/fakehost", False)),
                          env=tuple(sorted(ms.CLEARED_PROXY_ENV.items())), image=self.args.image,
                          command=("bash", "/runner/negative-in-outer.sh"))
        self.outer = (name, cidfile)
        self.say(f"outer: {spec}")
        with open(self.evidence / f"{self.args.step}.outer.log", "wb") as out:
            proc = self.endpoint.run_container(spec).popen(stdout=out, stderr=subprocess.STDOUT)
            rc = self.wait_bounded(proc, self.left() - self.margin)
        self.say(f"outer container exit {rc} (expected 0: the runner inside exited 3)")
        return rc == 0

    def sweep(self) -> None:
        """Remove every container recorded as started under the demo root, and only those."""
        if not self.root:
            return
        targets = []
        if getattr(self, "outer", None):
            targets.append((self.outer[1], self.outer[0], self.root.token))
        for work in sorted((self.root.path / "work").glob("mutate-sandboxed-*")):
            try:
                token = (work / ms.OWNER_FILE).read_text()
            except OSError:
                continue
            for cid in sorted((work / "cids").glob("*.cid")):
                targets.append((cid, f"mutate-sandboxed-{token[:12]}-{cid.stem}", token))
        for cidfile, name, token in targets:
            try:
                # One emergency budget past the demo's deadline, consumed by every call (TXE-8053).
                self.cleanup.append(ms.remove_owned_container(self.endpoint, cidfile, name, token,
                                                              self.end + ms.EMERGENCY_CLEANUP_S))
            except (OSError, subprocess.TimeoutExpired, ms.Refused) as e:
                self.cleanup.append(f"{name}: cleanup error {e}")
        self.say(f"container sweep: {self.cleanup or 'nothing recorded'}")


def endpoint_flags(args) -> list[str]:
    """The endpoint options as given to the demo, for the runner it starts."""
    out = []
    for flag, value in (("--docker-test-double", args.docker_test_double), ("--docker-client", args.docker_client),
                        ("--docker-socket", args.docker_socket), ("--docker-config-dir", args.docker_config_dir),
                        ("--docker-daemon-id-file", args.docker_daemon_id_file)):
        if value is not None:
            out += [flag, value]
    return out


def parse(argv):
    p = argparse.ArgumentParser(description="TXE-7549 acceptance demonstration, one step per call.")
    p.add_argument("step", choices=["sandboxed", "outer-negative"])
    p.add_argument("evidence", type=Path)
    p.add_argument("image")
    p.add_argument("--deadline", type=int, help="seconds for the whole demo (default 300 / 180)")
    # The runner's endpoint options (TXE-9403), checked by the demo's own pin and passed to the runner.
    p.add_argument("--docker-client", metavar="ABS")
    p.add_argument("--docker-socket", metavar="PATH")
    p.add_argument("--docker-config-dir", metavar="DIR")
    p.add_argument("--docker-daemon-id-file", metavar="FILE")
    p.add_argument("--docker-test-double", metavar="PATH", help="tests only (see the runner)")
    args = p.parse_args(argv)
    if args.deadline is None:
        args.deadline = 300 if args.step == "sandboxed" else 180
    return args


def main(argv) -> int:
    args = parse(argv)
    end = time.monotonic() + args.deadline  # the clock starts before any preflight
    if not args.image.startswith("sha256:"):
        print("give the image by its immutable id (sha256:...), not a tag", file=sys.stderr)
        return 2
    if args.deadline < 30:
        print("--deadline must be at least 30 seconds", file=sys.stderr)
        return 2
    args.deadline_at = end
    try:
        endpoint = ms.pin_docker_endpoint(ms.endpoint_inputs(args, os.environ))
        image = endpoint.image_config(args.image).run(timeout=min(60.0, (end - time.monotonic()) / 3))
        ms.refuse_declared_volumes(args.image, image.volumes)
    except subprocess.TimeoutExpired:
        print("docker image inspect did not answer inside the deadline's preflight budget", file=sys.stderr)
        return 1
    except ms.Stopped as e:
        print(f"stopped: {e}", file=sys.stderr)
        return 1
    except ms.Refused as e:
        print(f"refused: {e}; this demonstration pulls nothing", file=sys.stderr)
        return 2
    args.evidence.mkdir(parents=True, exist_ok=True)
    demo = Demo(args, end)
    demo.endpoint = endpoint
    for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(sig, ms.stop_on_signal)
    ok = False
    try:
        demo.root = ms.WorkDir(Path(tempfile.gettempdir()))
        demo.say(f"== {args.step} image {args.image} deadline {args.deadline}s root {demo.root.path}")
        ok = demo.sandboxed() if args.step == "sandboxed" else demo.outer_negative()
    except ms.Stopped as e:
        demo.say(f"stopped: {e}")
    finally:
        for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(sig, signal.SIG_IGN)
        demo.sweep()
        if demo.root:
            if ok:
                try:
                    demo.root.remove()
                    demo.say(f"removed {demo.root.path}")
                except (ms.Refused, OSError) as e:
                    demo.say(f"left {demo.root.path}: {e}")
            else:
                demo.say(f"kept {demo.root.path} as evidence")
        demo.say(f"result: {'EXPECTED' if ok else 'NOT AS EXPECTED'} after {args.deadline - demo.left():.1f}s")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
