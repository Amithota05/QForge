package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"qforge/internal/forge"
)

func TestCLIWorkflow(t *testing.T) {
	root := filepath.Join(t.TempDir(), "demo")
	t.Setenv("QFORGE_HOME", root)
	t.Setenv("QFORGE_MASTER_FILE", "")
	t.Setenv("QFORGE_TOKEN", "")
	t.Chdir(t.TempDir())
	invoke := func(ok bool, cmd string) {
		t.Helper()
		err := run(strings.Fields(cmd))
		if (err == nil) != ok {
			t.Fatalf("%s unexpected result %v", cmd, err)
		}
	}
	use := func(role string) { t.Setenv("QFORGE_TOKEN_FILE", filepath.Join(root, "tokens", "atelier", role)) }
	invoke(true, "init")
	invoke(false, "init")
	v, err := forge.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Close()
	srv := httptest.NewServer(v.Handler())
	defer srv.Close()
	t.Setenv("QFORGE_URL", srv.URL)
	use("admin")
	invoke(true, "create -project app")
	invoke(true, "trust -project app -epoch 1 -out pinned.qft")
	invoke(false, "trust -project app -epoch 1 -out pinned.qft")
	if err = os.WriteFile("app.bin", []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(true, "hash -file app.bin")
	use("developer")
	args := " -project app -version v1 -epoch 1 -file app.bin"
	invoke(true, "request"+args)
	invoke(false, "approve"+args)
	use("approver")
	invoke(true, "approve"+args)
	use("auditor")
	invoke(true, "fetch -project app -version v1 -out app.qfs")
	invoke(true, "audit")
	check := " -project app -version v1 -file app.bin -bundle app.qfs"
	offline := "verify -org atelier -trust pinned.qft" + check
	invoke(true, "check"+check)
	invoke(true, offline)
	invoke(false, offline+" -policy pqc")
	invoke(false, offline+" -org other")
	if err = os.WriteFile("app.bin", []byte("fata"), 0600); err != nil {
		t.Fatal(err)
	}
	invoke(false, "check"+check)
	invoke(false, offline)
	invoke(false, "policy -project app -epoch 1")
	invoke(false, "serve -listen 0.0.0.0:9000")
	invoke(false, "state -role admin")
}

func TestNoRedirectOrCleartext(t *testing.T) {
	t.Setenv("QFORGE_TOKEN_FILE", "")
	t.Setenv("QFORGE_TOKEN", "qf_"+strings.Repeat("1", 64))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/next" {
			t.Error("redirect followed")
		}
		http.Redirect(w, r, "/next", 307)
	}))
	defer srv.Close()
	for _, base := range []string{srv.URL, "http://example.invalid", "https://user:password@example.invalid", "https://example.invalid/a"} {
		t.Setenv("QFORGE_URL", base)
		if err := run([]string{"state"}); err == nil {
			t.Fatal("invalid endpoint accepted")
		}
	}
}
