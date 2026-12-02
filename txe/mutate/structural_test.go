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
import ast, json, re, sys
src = open(sys.argv[1]).read()
cfg = json.loads(sys.argv[2])
CLASSIFIED = {k: v for k, v in cfg["classified"].items()}
ENDPOINT = set(cfg["endpoint_scopes"] or [])  # null for fixture-demo, which has no endpoint code
PROC = {"subprocess": {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"},
        "os": {"system", "popen", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe",
               "spawnv", "spawnve", "spawnvp", "spawnvpe", "spawnl", "spawnle", "spawnlp", "spawnlpe",
               "posix_spawn", "posix_spawnp", "fork", "forkpty"},
        "pty": {"spawn", "fork"}}
DYNAMIC_MODULES = set(PROC) | {"importlib", "ctypes", "multiprocessing", "asyncio"}
BANNED_IMPORTS = {"multiprocessing", "asyncio"}  # ctypes: only the pinned statx loader (erratum 2, B)
# Erratum 2, A: the open(2) flags the runner reads with getattr(os, "<flag>", 0) today, by name.
OS_FLAG_NAMES = {"O_NOFOLLOW", "O_DIRECTORY", "O_NONBLOCK", "O_CLOEXEC"}
# Erratum 2, B: ctypes lives only in these two functions, each pinned whole by its AST.
STATX_LOADER, STATX_USER = "_statx_function", "statx_birth"
PINNED = cfg.get("pinned") or {}
CT_OK = STATX_LOADER in PINNED and STATX_USER in PINNED
PROTECTED = {"ctypes", "_statx", STATX_LOADER}
problems = []
tree = ast.parse(src)
modules, funcs = {}, {}  # local name -> module, local name -> "module.attr"
plain_os = False  # os is bound by a plain "import os"
for node in ast.walk(tree):
    if isinstance(node, ast.Import):
        for a in node.names:
            top = a.name.split(".")[0]
            if top in BANNED_IMPORTS:
                problems.append(f"line {node.lineno}: imports {a.name}")
            if a.name == "os" and a.asname is None:
                plain_os = True
            modules[a.asname or top] = a.name if a.asname else top
    elif isinstance(node, ast.ImportFrom):
        mod = (node.module or "").split(".")[0]
        if mod in BANNED_IMPORTS or mod == "ctypes":
            problems.append(f"line {node.lineno}: imports from {node.module}")
        for a in node.names:
            if mod in PROC and a.name in PROC[mod]:
                funcs[a.asname or a.name] = f"{mod}.{a.name}"
            elif mod in PROC or mod == "importlib" or mod == "ctypes":
                modules[a.asname or a.name] = f"{mod}.{a.name}"
for node in ast.walk(tree):  # no rebinding of a process-capable module, and nothing assigned to "os"
    if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
        value = node.value
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if isinstance(value, ast.Name) and value.id in modules and modules[value.id].split(".")[0] in DYNAMIC_MODULES:
            problems.append(f"line {node.lineno}: rebinds the module {value.id}")
        for tg in targets:
            for n in ast.walk(tg):
                if isinstance(n, ast.Name) and n.id == "os":
                    problems.append(f"line {node.lineno}: assigns to the name os")
# The one admitted CDLL shape: ctypes.CDLL(None, use_errno=True).statx (its .CDLL node is recorded).
cdll_ok, tuple_ok = set(), set()
for node in ast.walk(tree):
    if isinstance(node, ast.Attribute) and node.attr == "statx" and isinstance(node.value, ast.Call):
        c = node.value
        if isinstance(c.func, ast.Attribute) and c.func.attr == "CDLL" and isinstance(c.func.value, ast.Name) \
                and c.func.value.id == "ctypes" and len(c.args) == 1 and isinstance(c.args[0], ast.Constant) \
                and c.args[0].value is None and len(c.keywords) == 1 and c.keywords[0].arg == "use_errno" \
                and isinstance(c.keywords[0].value, ast.Constant) and c.keywords[0].value.value is True:
            cdll_ok.add(id(c.func))
    if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) \
            and node.targets[0].id == "found" and isinstance(node.value, ast.Tuple) and len(node.value.elts) == 2 \
            and isinstance(node.value.elts[0], ast.Name) and node.value.elts[0].id == "ctypes":
        tuple_ok.add(id(node.value.elts[0]))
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
            name = node.args[1] if len(node.args) > 1 else None
            lit = name.value if isinstance(name, ast.Constant) and isinstance(name.value, str) else None
            if lit is None:
                problems.append(f"line {node.lineno}: getattr with a computed name")
            elif lit in PROTECTED:
                problems.append(f"line {node.lineno}: getattr of {lit}")
            elif isinstance(t, ast.Call):
                problems.append(f"line {node.lineno}: getattr on a process-capable or dynamic object")
            elif is_process_module(t):
                default = node.args[2] if len(node.args) == 3 else None
                inert = isinstance(default, ast.Constant) and type(default.value) is int
                if not (t.id == "os" and plain_os and modules.get("os") == "os" and lit in OS_FLAG_NAMES
                        and inert and not node.keywords):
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
        if node.attr in PROTECTED:
            problems.append(f"line {node.lineno}: {node.attr} reached as an attribute")
        v = node.value
        if isinstance(v, ast.Name) and v.id == "ctypes":
            q = self.qual()
            ok = (q == STATX_LOADER and (id(node) in cdll_ok or re.fullmatch(r"c_[a-z0-9_]+", node.attr))) \
                or (q == STATX_USER and node.attr == "create_string_buffer")
            if not (CT_OK and ok):
                problems.append(f"line {node.lineno}: ctypes.{node.attr} outside the pinned statx grammar")
            self.judged.add(id(v))
        self.generic_visit(node)
    judged = set()  # ctypes names already judged as an attribute's value
    def visit_Import(self, node):
        for a in node.names:
            if a.name.split(".")[0] == "ctypes":
                ctypes_imports.append(node.lineno)
                if not (CT_OK and a.name == "ctypes" and a.asname is None and self.qual() == STATX_LOADER):
                    problems.append(f"line {node.lineno}: imports {a.name}")
    def visit_Name(self, node):
        if isinstance(node.ctx, ast.Load) and node.id in PROTECTED and id(node) not in self.judged:
            q = self.qual()
            ok = (node.id == "ctypes" and q == STATX_LOADER and id(node) in tuple_ok) \
                or (node.id == "_statx" and q == STATX_LOADER) or (node.id == STATX_LOADER and q == STATX_USER)
            if not (CT_OK and ok):
                problems.append(f"line {node.lineno}: {node.id} loaded in {q or 'module scope'}")
ctypes_imports = []
V().visit(tree)
if len(ctypes_imports) > 1:
    problems.append(f"ctypes is imported {len(ctypes_imports)} times")
for fname, want in PINNED.items():
    defs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == fname]
    exp = ast.parse(want).body
    if len(defs) != 1 or len(exp) != 1 or ast.dump(defs[0]) != ast.dump(exp[0]):
        problems.append(f"{fname} differs from its pinned AST (erratum 2)")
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
	Pinned          map[string]string         `json:"pinned,omitempty"`
}

// The TXE-8535 statx loader and its one caller, pinned whole (DESIGN rev 4.2 erratum 2, B): the
// only places ctypes may appear. The checker compares ASTs (comments and positions do not count), so
// any change to either function, ctypes use or not, fails TestDockerSitesClosedAllowlist.
const statxLoaderPin = `def _statx_function():
    if not _statx:
        found = None
        if sys.platform.startswith("linux"):
            import ctypes
            try:
                fn = ctypes.CDLL(None, use_errno=True).statx
            except (OSError, AttributeError):
                pass
            else:
                fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_uint, ctypes.c_void_p]
                fn.restype = ctypes.c_int
                found = (ctypes, fn)
        _statx.append(found)
    return _statx[0]
`

const statxUserPin = `def statx_birth(path) -> int | None:
    """The birth time of path itself (never followed through a final symlink), in nanoseconds, from
    statx(2); None where there is no statx, it fails, or the filesystem records no birth time."""
    found = _statx_function()
    if found is None:
        return None
    ctypes, fn = found
    buf = ctypes.create_string_buffer(STATX_SIZE)
    if fn(STATX_AT_FDCWD, os.fsencode(path), STATX_AT_SYMLINK_NOFOLLOW, STATX_BTIME, buf) != 0:
        return None
    (mask,) = struct.unpack_from("=I", buf, 0)
    if not mask & STATX_BTIME:
        return None
    sec, nsec = struct.unpack_from("=qI", buf, STATX_BTIME_OFFSET)
    return sec * 1_000_000_000 + nsec
`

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
	Pinned: map[string]string{"_statx_function": statxLoaderPin, "statx_birth": statxUserPin},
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
		"literal docker run":                   "def _m(x):\n    subprocess.run([\"docker\", \"inspect\", x])\n",
		"shutil.which docker":                  "def _m():\n    return shutil.which(\"docker\")\n",
		"DOCKER_HOST read":                     "def _m():\n    return os.environ[\"DOCKER_HOST\"]\n",
		"unclassified Popen":                   "def _m(a):\n    subprocess.Popen(a)\n",
		"second site in a classified function": "def seed_modules(a):\n    subprocess.run([\"go\", \"mod\"])\n    subprocess.run([\"go\", \"mod\"])\n",
		"getattr subprocess":                   "def _m(a):\n    getattr(subprocess, \"run\")(a)\n",
		"getattr import_module":                "import importlib\ndef _m(a):\n    getattr(importlib.import_module(\"subprocess\"), \"run\")(a)\n",
		"__import__":                           "def _m(a):\n    __import__(\"subprocess\").Popen(a)\n",
		"from-import alias":                    "from subprocess import Popen as P\ndef _m(a):\n    P(a)\n",
		"os alias posix_spawn":                 "import os as o\ndef _m(a):\n    o.posix_spawn(a[0], a, {})\n",
		"pty.spawn":                            "import pty\ndef _m(a):\n    pty.spawn(a)\n",
		"ctypes":                               "import ctypes\n",
		"client attribute read":                "def _m(ep):\n    return ep._client\n",
		"globals lookup":                       "def _m(a):\n    globals()[\"subprocess\"].run(a)\n",
		// Erratum 2, A: only getattr(os, "<enumerated flag>", <int literal>) on the plain os binding.
		"getattr os computed name":        "def _m(n):\n    return getattr(os, n, 0)\n",
		"getattr os system, None default": "def _m(a):\n    getattr(os, \"system\", None)(a)\n",
		"getattr os system, int default":  "def _m():\n    return getattr(os, \"system\", 0)\n",
		"getattr os flag, no default":     "def _m():\n    return getattr(os, \"O_NOFOLLOW\")\n",
		"getattr os flag, name default":   "def _m(x):\n    return getattr(os, \"O_NOFOLLOW\", x)\n",
		"getattr os flag not enumerated":  "def _m():\n    return getattr(os, \"O_APPEND\", 0)\n",
		"getattr through o = os":          "def _m():\n    o = os\n    return getattr(o, \"O_NOFOLLOW\", 0)\n",
		"getattr through import os as o":  "import os as o\ndef _m():\n    return getattr(o, \"O_NOFOLLOW\", 0)\n",
		"getattr importlib with default":  "import importlib\ndef _m():\n    return getattr(importlib, \"import_module\", None)\n",
		// Erratum 2, B: ctypes only in the pinned statx loader and its one caller.
		"ctypes in another function":  "def _m():\n    import ctypes\n    return ctypes.CDLL(None, use_errno=True).statx\n",
		"import ctypes as c":          "def _m():\n    import ctypes as c\n    return c\n",
		"from ctypes import CDLL":     "from ctypes import CDLL\n",
		"_statx read elsewhere":       "def _m():\n    return _statx[0]\n",
		"loader called elsewhere":     "def _m():\n    return _statx_function()\n",
		"second caller via index":     "def _m():\n    c = _statx_function()[0]\n    return c.CDLL(None).system\n",
		"getattr of _statx":           "def _m(x):\n    return getattr(x, \"_statx\", None)\n",
		"_statx reached as attribute": "def _m(x):\n    return x._statx\n",
	}
	// Doctored copies made by changing the pinned statx functions in place: each must be refused,
	// both for its ctypes shape and because the function no longer matches its pinned AST.
	edits := map[string][2]string{
		"CDLL without use_errno": {"ctypes.CDLL(None, use_errno=True).statx", "ctypes.CDLL(None).statx"},
		"CDLL other attribute":   {"ctypes.CDLL(None, use_errno=True).statx", "ctypes.CDLL(None, use_errno=True).system"},
		"CDLL library name":      {"ctypes.CDLL(None, use_errno=True).statx", "ctypes.CDLL(\"libc.so.6\", use_errno=True).statx"},
		"other ctypes attribute in statx_birth": {"buf = ctypes.create_string_buffer(STATX_SIZE)",
			"buf = ctypes.create_string_buffer(STATX_SIZE)\n    ctypes.memmove(buf, buf, 0)"},
		"getattr flag dropped default": {"DIR_FLAGS = os.O_RDONLY | getattr(os, \"O_DIRECTORY\", 0)",
			"DIR_FLAGS = os.O_RDONLY | getattr(os, \"O_DIRECTORY\")"},
		// Root's rows for the statx_birth exception (msg_2214a8dcf09b): aliasing or rebinding of
		// ctypes or of the tuple element, and any change to either pinned function's AST.
		"ctypes aliased in statx_birth":   {"ctypes, fn = found", "ctypes, fn = found\n    c = ctypes"},
		"tuple element rebound in loader": {"found = (ctypes, fn)", "alias = ctypes\n                found = (alias, fn)"},
		"statx_birth unpacks under another name": {"ctypes, fn = found\n    buf = ctypes.create_string_buffer(STATX_SIZE)",
			"c, fn = found\n    buf = c.create_string_buffer(STATX_SIZE)"},
		"statx_birth AST changed": {"ctypes, fn = found\n    buf", "(ctypes, fn) = found\n    buf = None\n    buf"},
		"loader AST changed":      {"return _statx[0]", "return _statx[-1]"},
	}
	dir := t.TempDir()
	for name, e := range edits {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, 1, strings.Count(string(src), e[0]), "the edit's anchor occurs once in the runner")
			p := dir + "/edit-" + strings.ReplaceAll(name, " ", "-") + ".py"
			require.NoError(t, os.WriteFile(p, []byte(strings.Replace(string(src), e[0], e[1], 1)), 0o644))
			assert.NotEqual(t, "OK", checkSites(t, p, runnerSites), "the checker must reject: "+name)
		})
	}
	for name, add := range bypasses {
		t.Run(name, func(t *testing.T) {
			p := dir + "/" + strings.ReplaceAll(name, " ", "-") + ".py"
			require.NoError(t, os.WriteFile(p, append(append([]byte{}, src...), []byte("\n\n"+add)...), 0o644))
			assert.NotEqual(t, "OK", checkSites(t, p, runnerSites), "the checker must reject: "+name)
		})
	}
}
