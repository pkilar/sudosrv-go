// SPDX-License-Identifier: Apache-2.0

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// SIGHUP is caught by the first statement of main: until then it kills the
// process, and no test can put a signal between two statements to show it.
func TestMainCatchesSighupFirst(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "main.go", nil, 0)
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "main" || fn.Recv != nil {
			continue
		}
		assign, ok := fn.Body.List[0].(*ast.AssignStmt)
		if !ok {
			t.Fatalf("main begins with a %T", fn.Body.List[0])
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			t.Fatalf("main begins by assigning a %T", assign.Rhs[0])
		}
		if name, ok := call.Fun.(*ast.Ident); !ok || name.Name != "catchReload" {
			t.Errorf("main begins by calling %v, want catchReload", call.Fun)
		}
		return
	}
	t.Fatal("no func main in main.go")
}
