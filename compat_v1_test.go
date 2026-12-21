package mist

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Old checkouts can use a different module host. Rewrite just the Mist
// import literals in the temporary copy, leaving the rest of the file intact.
func remapMistImports(t *testing.T, src, dest string) string {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, parser.ImportsOnly)
	if err != nil {
		t.Fatal(err)
	}
	// Work backwards so offsets stay valid when the new path differs in length.
	for i := len(file.Imports) - 1; i >= 0; i-- {
		lit := file.Imports[i].Path
		path, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Fatal(err)
		}
		host, rest, ok := strings.Cut(path, "/")
		if !ok || host == "" || (rest != "mistgate/mist" && !strings.HasPrefix(rest, "mistgate/mist/")) {
			continue
		}
		start := fset.PositionFor(lit.Pos(), false).Offset
		end := fset.PositionFor(lit.End(), false).Offset
		src = src[:start] + strconv.Quote(dest+strings.TrimPrefix(rest, "mistgate/mist")) + src[end:]
	}
	return src
}

func TestRemapMistImports(t *testing.T) {
	const src = `package example
import (
	m "example.test/mistgate/mist"
	"github.com/mistgate/mist/frame"
	"example.test/mistgate/mist-client"
)
const untouched = "example.test/mistgate/mist"
`
	const want = `package example
import (
	m "compat.test/legacy"
	"compat.test/legacy/frame"
	"example.test/mistgate/mist-client"
)
const untouched = "example.test/mistgate/mist"
`
	if got := remapMistImports(t, src, "compat.test/legacy"); got != want {
		t.Fatalf("unexpected remap: %s", got)
	}
}

// MIST_V1_DIR must point to a trusted checkout of a previous Go release.
// Compile both implementations in one process. Only package import paths in
// the copied source change. No checkout or network fetch.
func TestV1ReleaseInterop(t *testing.T) {
	old := os.Getenv("MIST_V1_DIR")
	if old == "" {
		t.Skip("set MIST_V1_DIR to a v1 source tree from before proof-v1")
	}
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat(root)
	if err != nil {
		t.Fatal(err)
	}
	previous, err := os.Stat(old)
	if err != nil {
		t.Fatal(err)
	}
	if os.SameFile(current, previous) {
		t.Fatal("MIST_V1_DIR must refer to a separate v1 source tree")
	}
	tmp := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(tmp, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	write("go.mod", fmt.Sprintf(`module compat.test
go 1.27.0
godebug multipathtcp=0
require github.com/mistgate/mist v0.0.0
replace github.com/mistgate/mist => %q
`, filepath.ToSlash(root)))
	for _, pkg := range []string{".", "frame", "pipe", "session"} {
		src := filepath.Join(old, pkg)
		dst := filepath.Join("legacy", pkg)
		if err := os.MkdirAll(filepath.Join(tmp, dst), 0700); err != nil {
			t.Fatal(err)
		}
		files, err := os.ReadDir(src)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			name := file.Name()
			if file.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			data := read(filepath.Join(src, name))
			write(filepath.Join(dst, name), remapMistImports(t, data, "compat.test/legacy"))
		}
	}
	// Identify the old transport independently of the negotiated header.
	// Older releases may implement window-v1 and tlv-v1 independently.
	write(filepath.Join("legacy", "pipe", "compat_features.go"), `package pipe

func SupportsWindowForTest() bool {
	_, ok := any((*stream)(nil)).(interface{ MistWindow() bool })
	return ok
}

func SupportsSettingsForTest() bool {
	_, ok := any((*stream)(nil)).(interface{ MistSettings() bool })
	return ok
}
`)
	write("interop_test.go", read("testdata/v1_compat_test.go"))
	cmd := exec.CommandContext(t.Context(), "go", "test", "-mod=readonly", "-timeout=90s", "-count=1", "-v", ".")
	cmd.Dir = tmp
	cmd.Env = append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local", "GOPROXY=off", "GOSUMDB=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("v1 compatibility: %v\n%s", err, out)
	} else {
		t.Logf("v1 source %s\n%s", old, out)
	}
}
