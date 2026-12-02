//go:build !windows

// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package mutate_test

import (
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// siteChecker is a STATIC checker (Python's ast; the source is parsed, never imported or run) of
// every process-creation site in a file (TXE-9403, DESIGN rev 4.2 §6 "Structural"). The file is
// written in a restricted grammar, and this enforces it: every site must be in the classified table
// with its count and argv shape; dynamic routes to a process (getattr on a process module,
// importlib, __import__, exec, eval, compile, vars()/globals()/__dict__ lookups) and the ctypes,
// multiprocessing and asyncio modules are refused; a "docker" argv literal, shutil.which("docker"),
// a DOCKER_* name or the endpoint's client attribute outside the endpoint code is refused.
const siteChecker = `
import ast, json, sys
src = open(sys.argv[1]).read()
cfg = json.loads(sys.argv[2])
CLASSIFIED = {k: v for k, v in cfg["classified"].items()}
ENDPOINT = set(cfg["endpoint_scopes"])
PROC = {"subprocess": {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"},
        "os": {"system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
               "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
               "posix_spawn", "posix_spawnp", "fork", "forkpty"},
        "pty": {"spawn", "fork"}}
DYNAMIC_MODULES = set(PROC) | {"importlib", "ctypes", "multiprocessing", "asyncio"}
BANNED_IMPORTS = {"ctypes", "multiprocessing", "asyncio"}
problems = []
tree = ast.parse(src)
modules, funcs = {}, {}  # local name -> module, local name -> "module.attr"
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        for a in node.names:
            top = a.name.split(".")[0]
            if top in BANNED_IMPORTS:
                problems.append(f"line {node.lineno}: imports {a.name}")
            modules[a.asname or top] = a.name if a.asname else top
    elif isinstance(node, ast.ImportFrom):
        mod = (node.module or "").split(".")[0]
        if mod in BANNED_IMPORTS:
            problems.append(f"line {node.lineno}: imports from {node.module}")
        for a in node.names:
            if mod in PROC and a.name in PROC[mod]:
                funcs[a.asname or a.name] = f"{mod}.{a.name}"
            elif mod in PROC or mod == "importlib":
                modules[a.asname or a.name] = f"{mod}.{a.name}"
def callee(f):
    if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name):
        m = modules.get(f.value.id)
        if m in PROC and f.attr in PROC[m]:
            return f"{m}.{f.attr}"
    if isinstance(f, ast.Name) and f.id in funcs:
        return funcs[f.id]
    return None
def is_process_module(n):
    return isinstance(n, ast.Name) and modules.get(n.id, "").split(".")[0] in DYNAMIC_MODULES
counts, shapes = {}, {}
class V(ast.NodeVisitor):
    def __init__(self):
        self.stack = []
    def scoped(self, node):
        self.stack.append(node.name); self.generic_visit(node); self.stack.pop()
    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = scoped
    def qual(self):
        return ".".join(self.stack)
    def in_endpoint(self):
        q = self.qual()
        return q in ENDPOINT or any(q.startswith(s + ".") for s in ENDPOINT) or (not q and self.module_ok)
    module_ok = True
    def visit_Call(self, node):
        c = callee(node.func)
        q = self.qual()
        if c:
            key = q + "|" + c
            counts[key] = counts.get(key, 0) + 1
            shapes.setdefault(key, []).append(node)
        f = node.func
        if isinstance(f, ast.Name) and f.id in ("__import__", "exec", "eval", "compile"):
            problems.append(f"line {node.lineno}: {f.id}()")
        if isinstance(f, ast.Attribute) and f.attr == "import_module":
            problems.append(f"line {node.lineno}: import_module()")
        if isinstance(f, ast.Name) and f.id == "getattr" and node.args:
            t = node.args[0]
            if is_process_module(t) or isinstance(t, ast.Call):
                problems.append(f"line {node.lineno}: getattr on a process-capable or dynamic object")
        if isinstance(f, ast.Attribute) and f.attr == "which" and isinstance(f.value, ast.Name) \
                and f.value.id == "shutil" and any(isinstance(a, ast.Constant) and a.value == "docker" for a in node.args):
            if q not in ("check_client",):
                problems.append(f"line {node.lineno}: shutil.which('docker') outside the resolver")
        self.generic_visit(node)
    def visit_Subscript(self, node):
        v = node.value
        if isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in ("vars", "globals", "locals"):
            problems.append(f"line {node.lineno}: {v.func.id}()[...]")
        if isinstance(v, ast.Attribute) and v.attr == "__dict__" and is_process_module(v.value):
            problems.append(f"line {node.lineno}: __dict__ of a process module")
        self.generic_visit(node)
    def visit_Constant(self, node):
        s = node.value
        if isinstance(s, str) and not self.in_endpoint():
            if s == "docker" or (s.endswith("/docker") and " " not in s):
                problems.append(f"line {node.lineno}: a docker literal outside the endpoint code ({self.qual()})")
            if s.startswith("DOCKER_") and s.replace("_", "").isalnum() and s.isupper():
                problems.append(f"line {node.lineno}: {s} outside the resolver ({self.qual()})")
    def visit_Attribute(self, node):
        if node.attr == "_client" and not self.qual().startswith("DockerEndpoint"):
            problems.append(f"line {node.lineno}: the endpoint's client read outside DockerEndpoint")
        self.generic_visit(node)
V().visit(tree)
for key, n in counts.items():
    want = CLASSIFIED.get(key)
    if want is None:
        problems.append(f"unclassified process site {key} (x{n})")
        continue
    if n > want["count"]:
        problems.append(f"{key}: {n} sites, the table allows {want['count']}")
    for node in shapes[key]:
        first = node.args[0] if node.args else None
        if want["argv"] is None:  # count only: the argv is built in a variable (fixture-demo's runner)
            continue
        if want["argv"] == "sealed":
            if not (isinstance(first, ast.Call) and "self._argv" in ast.unparse(first)):
                problems.append(f"{key}: argv is not the sealed attribute")
        else:
            if not isinstance(first, ast.List):
                problems.append(f"{key}: argv is not a list literal")
                continue
            got = [ast.unparse(e) for e in first.elts[:len(want["argv"])]]
            if got != want["argv"]:
                problems.append(f"{key}: argv starts {got}, the table says {want['argv']}")
if "DockerEndpoint" in ENDPOINT:
    for node in tree.body:
        if isinstance(node, ast.ClassDef) and node.name == "DockerEndpoint":
            public = sorted(f.name for f in node.body if isinstance(f, ast.FunctionDef) and not f.name.startswith("_"))
            if public != sorted(cfg["endpoint_methods"]):
                problems.append(f"DockerEndpoint's public methods are {public}")
print("\n".join(problems) if problems else "OK")
`

type siteConfig struct {
	Classified      map[string]map[string]any `json:"classified"`
	EndpointScopes  []string                  `json:"endpoint_scopes"`
	EndpointMethods []string                  `json:"endpoint_methods"`
}

var runnerSites = siteConfig{
	Classified: map[string]map[string]any{
		"PreparedCall._exec|subprocess.Popen": {"count": 1, "argv": "sealed"},
		"_probe|subprocess.run":               {"count": 1, "argv": []string{"client", "'context'", "'inspect'", "name"}},
		"read_acl|subprocess.run":             {"count": 1, "argv": []string{"'/bin/ls'"}},
		"clone_dir|subprocess.run":            {"count": 1, "argv": []string{"'cp'"}},
		"go_env|subprocess.run":               {"count": 1, "argv": []string{"'go'"}},
		"seed_modules|subprocess.run":         {"count": 1, "argv": []string{"'go'", "'mod'"}},
	},
	EndpointScopes: []string{"TRUSTED_CLIENTS", "check_client", "pin_docker_endpoint", "_pin", "_probe",
		"endpoint_inputs", "PreparedCall", "PreparedRead", "PreparedPull", "DockerEndpoint"},
	EndpointMethods: []string{"run_container", "inspect_running", "inspect_owner", "rm_force", "image_config",
		"pull_image", "daemon_identity", "recheck", "report", "store_empty"},
}

// fixture-demo.py runs docker too, so it carries its own site test (DESIGN §5): its one process
// site starts the runner, and every docker call goes through the endpoint it pins.
var demoSites = siteConfig{
	Classified: map[string]map[string]any{
		"Demo.sandboxed|subprocess.Popen": {"count": 1, "argv": nil},
	},
}

func checkSites(t *testing.T, file string, cfg siteConfig) string {
	t.Helper()
	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	out, err := exec.Command(python(t), "-I", "-B", "-c", siteChecker, file, string(raw)).CombinedOutput()
	require.NoError(t, err, string(out))
	return strings.TrimSpace(string(out))
}

// TestDockerSitesClosedAllowlist: rows 21 and the structural rule, with the meta-test's doctored
// copies (data, never executed), each of which the checker must reject.
func TestDockerSitesClosedAllowlist(t *testing.T) {
	assert.Equal(t, "OK", checkSites(t, script(t, "mutate-sandboxed.py"), runnerSites), "the runner, unmodified")
	assert.Equal(t, "OK", checkSites(t, script(t, "fixture-demo.py"), demoSites), "fixture-demo.py, unmodified")

	src, err := os.ReadFile("mutate-sandboxed.py")
	require.NoError(t, err)
	bypasses := map[string]string{
		"literal docker run":     "def _m(x):\n    subprocess.run([\"docker\", \"inspect\", x])\n",
		"shutil.which docker":    "def _m():\n    return shutil.which(\"docker\")\n",
		"DOCKER_HOST read":       "def _m():\n    return os.environ[\"DOCKER_HOST\"]\n",
		"unclassified Popen":     "def _m(a):\n    subprocess.Popen(a)\n",
		"second site in a classified function": "def seed_modules(a):\n    subprocess.run([\"go\", \"mod\"])\n    subprocess.run([\"go\", \"mod\"])\n",
		"getattr subprocess":     "def _m(a):\n    getattr(subprocess, \"run\")(a)\n",
		"getattr import_module":  "import importlib\ndef _m(a):\n    getattr(importlib.import_module(\"subprocess\"), \"run\")(a)\n",
		"__import__":             "def _m(a):\n    __import__(\"subprocess\").Popen(a)\n",
		"from-import alias":      "from subprocess import Popen as P\ndef _m(a):\n    P(a)\n",
		"os alias posix_spawn":   "import os as o\ndef _m(a):\n    o.posix_spawn(a[0], a, {})\n",
		"pty.spawn":              "import pty\ndef _m(a):\n    pty.spawn(a)\n",
		"ctypes":                 "import ctypes\n",
		"client attribute read":  "def _m(ep):\n    return ep._client\n",
		"globals lookup":         "def _m(a):\n    globals()[\"subprocess\"].run(a)\n",
	}
	dir := t.TempDir()
	for name, add := range bypasses {
		t.Run(name, func(t *testing.T) {
			p := dir + "/" + strings.ReplaceAll(name, " ", "-") + ".py"
			require.NoError(t, os.WriteFile(p, append(append([]byte{}, src...), []byte("\n\n"+add)...), 0o644))
			assert.NotEqual(t, "OK", checkSites(t, p, runnerSites), "the checker must reject: "+name)
		})
	}
}
