// Copyright (C) 2026 TXE
// SPDX-License-Identifier: GPL-3.0-or-later

package transportauth_test

import (
	"bufio"
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests keep every write of a machine credential file on the one path
// that records it (TXE-9236). They read source; they run nothing.

const transportauthImport = "github.com/dagucloud/dagu/v2/internal/txe/transportauth"

// registeredCredentialWriters is every call outside this package that writes
// a machine credential file, or builds a RefreshingSource, which rewrites the
// file when the provider rotates the refresh token: "file func Writer". A new
// call fails TestCredentialPersistenceCallSitesAreRegistered until it is
// listed here, with the Writer that names it.
var registeredCredentialWriters = []string{
	"internal/cmd/txe_enrol.go txeChannelCheck WriterEnrolChannelCheck",
	"internal/cmd/txe_enrol.go txeEnrolHub.await WriterEnrolWait",
	"internal/cmd/txe_enrol.go txeEnrolWrite WriterEnrol",
	"internal/cmd/txe_step_auth.go txeEnrolledRemote WriterStepAuth",
	"internal/service/worker/coordinator_client.go NewCoordinatorClient WriterWorker",
	"internal/service/worker/coordinator_client.go newChannelClient WriterWorker",
}

// The writer argument's position in each call that takes one.
var writerArgument = map[string]int{
	"WriteMachineCredential": 1,
	"NewRefreshingSource":    2,
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(".")
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, dir, parent, "no go.mod above the package")
		dir = parent
	}
}

// funcName is a declaration's name, with its receiver's type for a method.
func funcName(decl *ast.FuncDecl) string {
	if decl.Recv == nil || len(decl.Recv.List) == 0 {
		return decl.Name.Name
	}
	recv := decl.Recv.List[0].Type
	if star, ok := recv.(*ast.StarExpr); ok {
		recv = star.X
	}
	if ident, ok := recv.(*ast.Ident); ok {
		return ident.Name + "." + decl.Name.Name
	}
	return decl.Name.Name
}

// calledName is a call's function: "name" for a local call, "pkg.name" for a
// selector on an identifier.
func calledName(call *ast.CallExpr) string {
	switch fn := call.Fun.(type) {
	case *ast.Ident:
		return fn.Name
	case *ast.SelectorExpr:
		if x, ok := fn.X.(*ast.Ident); ok {
			return x.Name + "." + fn.Sel.Name
		}
		return fn.Sel.Name
	}
	return ""
}

// Inside this package, only persistCredential calls the raw writer, only the
// raw writer touches the file system to write, and both paths that can
// change what the file durably holds record an event.
func TestOnlyTheEmitterWritesACredentialFile(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	require.NoError(t, err)
	callers := map[string][]string{} // callee -> functions calling it
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					callee := calledName(call)
					callers[callee] = append(callers[callee], funcName(fn))
				}
				return true
			})
		}
	}
	only := func(callee string, allowed ...string) {
		t.Helper()
		for _, caller := range callers[callee] {
			assert.Contains(t, allowed, caller, "%s calls %s; a credential write goes through persistCredential", caller, callee)
		}
	}
	only("writeMachineCredential", "persistCredential")
	only("syncCredentialDir", "writeMachineCredential", "resyncCredentialDir")
	for _, fsWrite := range []string{"os.Rename", "os.WriteFile", "os.Create", "os.CreateTemp", "os.OpenFile", "os.Link", "os.Symlink"} {
		// createHubKey writes the hub's own key file (hubkey.go), not a
		// machine credential.
		only(fsWrite, "writeMachineCredential", "createHubKey")
	}
	for _, recorder := range []string{"persistCredential", "resyncCredentialDir"} {
		assert.Contains(t, callers["emitCredentialWrite"], recorder, "%s records its event", recorder)
	}
	assert.NotEmpty(t, callers["writeMachineCredential"], "the raw writer is still found by this test")
}

// Every call outside this package that writes a machine credential, or
// builds a source that may rewrite one, names a Writer constant and is
// registered; and no function outside this package that handles a
// MachineCredential writes a file or encodes it itself.
func TestCredentialPersistenceCallSitesAreRegistered(t *testing.T) {
	root := moduleRoot(t)
	self, err := filepath.Abs(".")
	require.NoError(t, err)
	fset := token.NewFileSet()
	var found []string
	var violations []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "testdata", "vendor", "ui", ".local":
				return filepath.SkipDir
			}
			if path == self {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path) //nolint:gosec // module source
		if err != nil {
			return err
		}
		if !bytes.Contains(src, []byte(transportauthImport)) {
			return nil
		}
		file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		alias := ""
		for _, imp := range file.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == transportauthImport {
				alias = "transportauth"
				if imp.Name != nil {
					alias = imp.Name.Name
				}
			}
		}
		if alias == "" || alias == "_" {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			handlesCredential := false
			var writes []string
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if x, ok := n.X.(*ast.Ident); ok && x.Name == alias && n.Sel.Name == "MachineCredential" {
						handlesCredential = true
					}
				case *ast.CallExpr:
					name := calledName(n)
					switch name {
					case "os.WriteFile", "os.Create", "os.CreateTemp", "os.OpenFile", "os.Rename",
						"json.Marshal", "json.MarshalIndent", "json.NewEncoder":
						writes = append(writes, name)
					}
					sel, ok := n.Fun.(*ast.SelectorExpr)
					if !ok {
						return true
					}
					x, ok := sel.X.(*ast.Ident)
					if !ok || x.Name != alias {
						return true
					}
					index, persists := writerArgument[sel.Sel.Name]
					if !persists {
						return true
					}
					writer := "<not a transportauth.Writer constant>"
					if index < len(n.Args) {
						if arg, ok := n.Args[index].(*ast.SelectorExpr); ok {
							if ax, ok := arg.X.(*ast.Ident); ok && ax.Name == alias && strings.HasPrefix(arg.Sel.Name, "Writer") {
								writer = arg.Sel.Name
							}
						}
					}
					found = append(found, rel+" "+funcName(fn)+" "+writer)
				}
				return true
			})
			if handlesCredential && len(writes) > 0 {
				violations = append(violations, rel+" "+funcName(fn)+" handles a MachineCredential and calls "+strings.Join(writes, ", "))
			}
		}
		return nil
	})
	require.NoError(t, err)
	found = slices.Compact(sortedCopy(found))
	assert.Equal(t, sortedCopy(registeredCredentialWriters), found,
		"a call that writes a machine credential, or builds a RefreshingSource, names its transportauth.Writer and is listed in registeredCredentialWriters")
	assert.Empty(t, violations, "a machine credential is written only by transportauth.WriteMachineCredential or a RefreshingSource")

	// Every Writer the package declares has a registered call site, so the
	// set cannot drift from the code.
	declared := declaredWriters(t)
	var used []string
	for _, entry := range registeredCredentialWriters {
		fields := strings.Fields(entry)
		used = append(used, fields[len(fields)-1])
	}
	for _, writer := range declared {
		assert.Contains(t, used, writer, "%s is declared but no registered call names it", writer)
	}
}

func sortedCopy(in []string) []string {
	out := slices.Clone(in)
	sort.Strings(out)
	return out
}

// declaredWriters is the Writer variables credential_event.go declares.
func declaredWriters(t *testing.T) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "credential_event.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	var writers []string
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			value, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range value.Names {
				if i >= len(value.Values) {
					continue
				}
				if lit, ok := value.Values[i].(*ast.CompositeLit); ok {
					if ident, ok := lit.Type.(*ast.Ident); ok && ident.Name == "Writer" {
						writers = append(writers, name.Name)
					}
				}
			}
		}
	}
	require.NotEmpty(t, writers)
	return writers
}

// scriptCredentialWrite matches a line that writes a file: a redirect to a
// path, a file-moving command at a command position, or a Python write.
var scriptCredentialWrite = regexp.MustCompile(`>>?\s*["$]?[^&\s]*credential\.json|(^|&&\s*|\|\|?\s*|\bthen\s+|\bdo\s+)(cp|mv|install|ln|tee|dd|truncate)\s|os\.(replace|rename|link|symlink)\(|shutil\.|open\([^)]*["'][wax]`)

// The script check finds the writes it is meant to, and passes the reads
// and messages the scripts have today.
func TestScriptCredentialWritePattern(t *testing.T) {
	for _, write := range []string{
		`printf '%s' "$x" > "$TXE_DAGU_HOME/worker-credential.json"`,
		`cp "$src" "$TXE_DAGU_HOME/worker-credential.json"`,
		`[ -n "$x" ] && mv -f "$tmp" "$TXE_DAGU_HOME/reviewer-credential.json"`,
		`os.replace(tmp, os.path.join(home, "worker-credential.json"))`,
		`with open(os.path.join(home, "worker-credential.json"), "w") as f:`,
	} {
		assert.True(t, scriptCredentialWrite.MatchString(write), write)
	}
	for _, read := range []string{
		`printf '  kept %s; install again without --no-credential to pass it\n' "$TXE_DAGU_HOME/worker-credential.json"`,
		`if [ "$credential_given" = none ] && [ -e "$TXE_DAGU_HOME/worker-credential.json" ]; then`,
		`if name.endswith("-credential.json"):`,
		`local given="$1" path="$2" machine_id="$3" default="$TXE_DAGU_HOME/worker-credential.json"`,
	} {
		assert.False(t, scriptCredentialWrite.MatchString(read), read)
	}
}

// No installer or watch script writes a machine credential file: only the
// dagu binary does, through the recorded path. The check is by line, over
// lines that name a *-credential.json file; it does not follow variables.
func TestNoScriptWritesAMachineCredential(t *testing.T) {
	root := moduleRoot(t)
	var checked int
	err := filepath.WalkDir(filepath.Join(root, "txe"), func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || (!strings.HasSuffix(path, ".sh") && !strings.HasSuffix(path, ".py")) {
			return nil
		}
		f, err := os.Open(path) //nolint:gosec // module source
		if err != nil {
			return err
		}
		defer func() { _ = f.Close() }()
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64<<10), 1<<20)
		for line := 1; scanner.Scan(); line++ {
			text := strings.TrimSpace(scanner.Text())
			if strings.HasPrefix(text, "#") || !strings.Contains(text, "credential.json") {
				continue
			}
			checked++
			rel, _ := filepath.Rel(root, path)
			assert.False(t, scriptCredentialWrite.MatchString(text), "%s:%d writes a machine credential file: %s", rel, line, text)
		}
		return scanner.Err()
	})
	require.NoError(t, err)
	assert.NotZero(t, checked, "the scripts that name the credential files are still found")
}
