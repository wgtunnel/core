package appsplit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// TestRelaysOnlyLeaveThroughGuard keeps the relay guard on the only way bypassed traffic leaves
// the host. On Windows nothing in the kernel stops relays while the kill switch is on, so a new
// socket path that skips the guard would be a leak no other test catches. It reads the source of
// both packages for every platform, whatever platform it runs on.
//
// Rules:
//   - splitengine opens no OS socket itself (its netlink socket for owner lookup aside) and gets
//     its dialer only through New.
//   - In appsplit, only bypassDial opens sockets or uses the bypass package.
//   - bypassDial is only ever passed to guardDial, and every engine is made with guardDial.
func TestRelaysOnlyLeaveThroughGuard(t *testing.T) {
	engine := parseSources(t, "../splitengine")
	policy := parseSources(t, ".")

	for _, f := range engine {
		ast.Inspect(f.file, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				// The owner lookup's sock_diag socket never leaves the host
				return !isNetlinkSocket(f, n)
			case *ast.SelectorExpr:
				if f.socketOp(n) {
					t.Errorf("%s: splitengine uses %s; dial through Engine.dial", f.pos(n), f.name(n))
				}
			}
			return true
		})
		for _, d := range f.file.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Body == nil || (fn.Recv == nil && fn.Name.Name == "New") {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for _, l := range n.Lhs {
						if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "dial" {
							t.Errorf("%s: Engine.dial is set outside New", f.pos(n))
						}
					}
				case *ast.KeyValueExpr:
					if k, ok := n.Key.(*ast.Ident); ok && k.Name == "dial" {
						t.Errorf("%s: Engine.dial is set outside New", f.pos(n))
					}
				}
				return true
			})
		}
	}

	guarded, refs, engines := 0, 0, 0
	for _, f := range policy {
		for _, d := range f.file.Decls {
			fn, inBypassDial := d.(*ast.FuncDecl)
			inBypassDial = inBypassDial && fn.Recv == nil && fn.Name.Name == "bypassDial"
			ast.Inspect(d, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if !inBypassDial && f.socketOp(n) {
						t.Errorf("%s: %s outside bypassDial skips the relay guard", f.pos(n), f.name(n))
					}
				case *ast.Ident:
					if n.Name == "bypassDial" && (fn == nil || n != fn.Name) {
						refs++
					}
				case *ast.CallExpr:
					if isCall(n, "guardDial") && len(n.Args) == 1 && isCall(n.Args[0], "bypassDial") {
						guarded++
					}
					if s, ok := n.Fun.(*ast.SelectorExpr); ok && f.imports[identName(s.X)] == enginePath && s.Sel.Name == "New" {
						engines++
						if len(n.Args) != 2 || !isCall(n.Args[1], "guardDial") {
							t.Errorf("%s: splitengine.New without guardDial", f.pos(n))
						}
					}
				}
				return true
			})
		}
	}
	if refs != guarded {
		t.Errorf("bypassDial is used %d times, only %d of them inside guardDial", refs, guarded)
	}
	if engines == 0 || guarded == 0 {
		t.Errorf("found %d engines and %d guarded dialers: the test no longer sees Wrap", engines, guarded)
	}
}

const enginePath = "github.com/wgtunnel/backend/splitengine"

// socketSelectors are the calls and types, by import path, that open or use an OS socket.
var socketSelectors = map[string]map[string]bool{
	"net": set("Dial", "DialTimeout", "DialTCP", "DialUDP", "DialIP", "DialUnix", "Dialer",
		"Listen", "ListenTCP", "ListenUDP", "ListenIP", "ListenUnix", "ListenUnixgram",
		"ListenPacket", "ListenMulticastUDP", "ListenConfig", "FileConn", "FilePacketConn"),
	// Sending needs a socket first, so opening one is enough to catch
	"syscall":                  set("Socket"),
	"golang.org/x/sys/unix":    set("Socket"),
	"golang.org/x/sys/windows": set("Socket", "WSASocket"),
	"net/http":                 nil, // every use: it dials on its own
	"crypto/tls":               nil,
	"github.com/wgtunnel/backend/bootstrap/bypass": nil,
}

type source struct {
	fset    *token.FileSet
	file    *ast.File
	imports map[string]string // local name → import path
}

func parseSources(t *testing.T, dir string) []source {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Skipf("no sources next to the test binary: %v", err)
	}
	var out []source
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		s := source{fset: fset, file: f, imports: map[string]string{}}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			local := p[strings.LastIndex(p, "/")+1:]
			if imp.Name != nil {
				local = imp.Name.Name
			}
			s.imports[local] = p
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		t.Skipf("no sources in %s", dir)
	}
	return out
}

func (s source) socketOp(e ast.Expr) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	names, listed := socketSelectors[s.imports[identName(sel.X)]]
	return listed && (names == nil || names[sel.Sel.Name])
}

func (s source) pos(n ast.Node) token.Position { return s.fset.Position(n.Pos()) }

func (s source) name(sel *ast.SelectorExpr) string {
	return s.imports[identName(sel.X)] + "." + sel.Sel.Name
}

// isNetlinkSocket reports a Socket call for an AF_NETLINK socket.
func isNetlinkSocket(s source, call *ast.CallExpr) bool {
	if !s.socketOp(call.Fun) || call.Fun.(*ast.SelectorExpr).Sel.Name != "Socket" || len(call.Args) == 0 {
		return false
	}
	fam, ok := call.Args[0].(*ast.SelectorExpr)
	return ok && fam.Sel.Name == "AF_NETLINK"
}

func isCall(e ast.Expr, name string) bool {
	c, ok := e.(*ast.CallExpr)
	return ok && identName(c.Fun) == name
}

func identName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

func set(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}
