package forge

import (
	"bytes"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func fixture(t *testing.T) (*Vault, string) {
	t.Helper()
	t.Setenv("QFORGE_MASTER_FILE", "")
	root := filepath.Join(t.TempDir(), "state")
	must(t, Init(root, "lab"))
	must(t, AddOrg(root, "other"))
	v, err := Open(root)
	must(t, err)
	t.Cleanup(func() { v.Close() })
	return v, root
}
func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
func roleToken(t *testing.T, root, org, role string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "tokens", org, role))
	must(t, err)
	return string(b)
}
func send(h http.Handler, method, op, token, body string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/api/v1/"+op, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Content-Type", "application/json")
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func invoke(t *testing.T, v *Vault, role, op string, in Input) (Result, error) {
	t.Helper()
	b, err := json.Marshal(in)
	must(t, err)
	response, err := v.execute(identity{"lab", role}, op, b)
	if err != nil {
		return Result{}, err
	}
	return response.(Result), nil
}
func act(t *testing.T, v *Vault, role, op string, in Input) Result {
	t.Helper()
	r, err := invoke(t, v, role, op, in)
	must(t, err)
	return r
}
func reject(t *testing.T, v *Vault, role, op string, in Input, want error) {
	t.Helper()
	_, err := invoke(t, v, role, op, in)
	if err != want {
		t.Fatalf("%s: %v, want %v", op, err, want)
	}
}
func artifact() Artifact { return Artifact{"app.jar", 1, strings.Repeat("b", 128)} }
func begin(t *testing.T, v *Vault) Input {
	t.Helper()
	f := artifact()
	in := Input{Project: "relay", Version: "v1", Epoch: 1, Policy: Dual, File: &f}
	act(t, v, "admin", "create", Input{Project: "relay", Policy: Dual})
	act(t, v, "developer", "request", in)
	return in
}

func TestPoliciesAndPins(t *testing.T) {
	for _, pol := range []string{Dual, Classic, PQ} {
		t.Run(pol, func(t *testing.T) {
			k, err := generate(1)
			must(t, err)
			m := Manifest{"lab", "relay", "v1", 1, pol, artifact()}
			s, err := k.sign(m)
			must(t, err)
			trust := k.Public.trust("lab", "relay")
			must(t, Verify(s, trust, m))
			other, err := generate(1)
			must(t, err)
			if Verify(s, other.Public.trust("lab", "relay"), m) == nil {
				t.Fatal("foreign key accepted")
			}
			for i := range 11 {
				fields := strings.Split(s, "\n")
				if fields[i] == "-" {
					fields[i] = "AAAA"
				} else {
					fields[i] = "-"
				}
				if Verify(strings.Join(fields, "\n"), trust, m) == nil {
					t.Fatalf("field %d ignored", i)
				}
			}
			for _, mutant := range []string{s + "\n", s + "tail", strings.ReplaceAll(s, "\n", "\r\n"), s[:len(s)-1], strings.Replace(s, "\n1\n", "\n01\n", 1)} {
				if Verify(mutant, trust, m) == nil {
					t.Fatal("accepted noncanonical packet")
				}
			}
			for i := range 7 {
				expected := m
				switch i {
				case 0:
					expected.Org = "other"
				case 1:
					expected.Project = "another"
				case 2:
					expected.Version = "v2"
				case 3:
					expected.File.Name = "swap.jar"
				case 4:
					expected.File.Size++
				case 5:
					expected.File.SHA = strings.Repeat("a", 128)
				case 6:
					expected.Policy = "unexpected"
				}
				if Verify(s, trust, expected) == nil {
					t.Fatal("context mismatch")
				}
			}
			edited := strings.Replace(s, "v1\n", "v2\n", 1)
			m.Version = "v2"
			if Verify(edited, trust, m) == nil {
				t.Fatal("unsigned metadata change")
			}
		})
	}
}

func TestTwoPersonApproval(t *testing.T) {
	v, _ := fixture(t)
	in := begin(t, v)
	for _, role := range []string{"admin", "auditor", "developer"} {
		reject(t, v, role, "approve", in, forbidden)
	}
	reject(t, v, "developer", "request", in, versionExists)
	wrong := *in.File
	wrong.Size++
	incorrect := in
	incorrect.File = &wrong
	reject(t, v, "approver", "approve", incorrect, conflict)
	act(t, v, "approver", "reject", Input{Project: "relay", Version: "v1"})
	reject(t, v, "approver", "approve", in, conflict)
	reject(t, v, "developer", "request", in, versionExists)
	reject(t, v, "auditor", "fetch", Input{Project: "relay", Version: "v1"}, conflict)
}

func TestConcurrentApproval(t *testing.T) {
	v, _ := fixture(t)
	in := begin(t, v)
	b, err := json.Marshal(in)
	must(t, err)
	var wg sync.WaitGroup
	var won atomic.Int32
	for range 24 {
		wg.Go(func() {
			_, err := v.execute(identity{"lab", "approver"}, "approve", b)
			if err == nil {
				won.Add(1)
			} else if err != conflict {
				t.Errorf("unexpected %v", err)
			}
		})
	}
	wg.Wait()
	x, err := v.load("lab")
	must(t, err)
	if won.Load() != 1 || x.Totals["approve"] != 1 {
		t.Fatal("multiple decisions")
	}
}

func TestRotationAndRevocation(t *testing.T) {
	v, _ := fixture(t)
	in := begin(t, v)
	act(t, v, "approver", "approve", in)
	bundle := act(t, v, "auditor", "fetch", Input{Project: "relay", Version: "v1"}).Bundle
	live := in
	live.Bundle = bundle
	live.Epoch = 0
	act(t, v, "auditor", "check", live)
	altered := live
	altered.Bundle += " "
	reject(t, v, "auditor", "check", altered, invalid)
	in.Version = "v2"
	act(t, v, "developer", "request", in)
	old := Input{Project: "relay", Epoch: 1}
	act(t, v, "admin", "rotate", old)
	reject(t, v, "admin", "rotate", old, conflict)
	reject(t, v, "approver", "approve", in, conflict)
	act(t, v, "auditor", "check", live)
	x, err := v.load("lab")
	must(t, err)
	key := x.Projects["relay"].Keys[0]
	if len(key.EdSeed)+len(key.MLSeed) > 0 || key.Public.Phase != "retired" {
		t.Fatal("private seed retained")
	}
	act(t, v, "admin", "revoke", old)
	reject(t, v, "auditor", "check", live, invalid)
	reject(t, v, "auditor", "trust", old, conflict)
	res := act(t, v, "admin", "revoke", Input{Project: "relay", Epoch: 2})
	if res.Epoch != 3 {
		t.Fatal("replacement missing")
	}
}

func TestPolicyChange(t *testing.T) {
	v, _ := fixture(t)
	in := begin(t, v)
	act(t, v, "approver", "approve", in)
	b := act(t, v, "auditor", "fetch", Input{Project: "relay", Version: "v1"})
	act(t, v, "admin", "policy", Input{Project: "relay", Epoch: 1, Policy: PQ})
	in.Epoch = 0
	in.Bundle = b.Bundle
	reject(t, v, "auditor", "check", in, invalid)
}

func TestBoundary(t *testing.T) {
	v, root := fixture(t)
	h := v.Handler()
	admin := roleToken(t, root, "lab", "admin")
	good := `{"project":"relay","policy":"dual"}`
	for _, tc := range []struct {
		name, body string
		code       int
	}{
		{"duplicate", `{"project":"x","project":"y","policy":"dual"}`, 400},
		{"unknown", `{"project":"x","policy":"dual","org":"other"}`, 400},
		{"case", `{"Project":"x","policy":"dual"}`, 400},
		{"null", `{"project":null,"policy":"dual"}`, 400},
		{"unsupported", `{"project":"relay","policy":"any"}`, 400},
		{"extra", good + good, 400}, {"size", strings.Repeat(" ", MaxPacket+1), 413},
		{"format", `{"project":"x/y","policy":"dual"}`, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if w := send(h, "POST", "create", admin, tc.body); w.Code != tc.code {
				t.Errorf("status %d", w.Code)
			}
		})
	}
	if send(h, "POST", "create", admin, good, "Origin", "https://foreign.invalid").Code != 403 {
		t.Fatal("foreign origin")
	}
	if send(h, "POST", "create", admin, good, "Content-Type", "text/plain").Code != 415 {
		t.Fatal("unexpected content type")
	}
	if send(h, "GET", "create", admin, "").Code != 405 {
		t.Fatal("method accepted")
	}
	if send(h, "POST", "create", admin, good).Code != 200 {
		t.Fatal("legitimate request denied")
	}
	if send(h, "POST", "create", roleToken(t, root, "lab", "developer"), good).Code != 403 {
		t.Fatal("access")
	}
	for range 30 {
		if send(h, "GET", "state", "bad", "").Code != 401 {
			t.Fatal("token")
		}
	}
	if send(h, "GET", "state", "bad", "").Code != 429 {
		t.Fatal("rate limit")
	}
	if send(h, "GET", "state", admin, "").Code != 200 {
		t.Fatal("valid token affected")
	}
}

func TestTenantIsolation(t *testing.T) {
	v, root := fixture(t)
	begin(t, v)
	h := v.Handler()
	for _, endpoint := range []string{"state", "audit", "metrics", "cbom"} {
		w := send(h, "GET", endpoint, roleToken(t, root, "other", "admin"), "")
		if w.Code != 200 || strings.Contains(w.Body.String(), "relay") {
			t.Fatalf("unexpected %s", endpoint)
		}
	}
	w := send(h, "POST", "trust", roleToken(t, root, "other", "admin"), `{"project":"relay","epoch":1}`)
	if w.Code != 404 {
		t.Fatal("cross-tenant access")
	}
	state := send(h, "GET", "state", roleToken(t, root, "lab", "auditor"), "")
	x, err := v.load("lab")
	must(t, err)
	k := x.Projects["relay"].Keys[0]
	for _, private := range []string{"Seed", b64.EncodeToString(k.MLSeed), b64.EncodeToString(k.EdSeed), x.Tokens["auditor"]} {
		if strings.Contains(state.Body.String(), private) {
			t.Fatal("private data in public view")
		}
	}
	if state.Header().Get("Cache-Control") != "no-store" || state.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("missing headers")
	}
}

func TestVaultDamageAndLock(t *testing.T) {
	v, root := fixture(t)
	begin(t, v)
	if _, err := Open(root); err == nil {
		t.Fatal("second writer")
	}
	path := v.path("lab")
	b, err := os.ReadFile(path)
	must(t, err)
	if bytes.Contains(b, []byte("relay")) {
		t.Fatal("plaintext on disk")
	}
	if err = Init(root, "lab"); err == nil {
		t.Fatal("init overwrote existing vault")
	}
	v.Close()
	for i, data := range [][]byte{b[:10], append(bytes.Clone(b), 0), bytes.Repeat([]byte{1}, len(b))} {
		must(t, os.WriteFile(path, data, 0600))
		if _, err := Open(root); err == nil {
			t.Fatalf("damage %d undetected", i)
		}
	}
	must(t, os.WriteFile(path, b, 0600))
	t.Setenv("QFORGE_MASTER_FILE", filepath.Join(t.TempDir(), "wrong"))
	must(t, os.WriteFile(os.Getenv("QFORGE_MASTER_FILE"), make([]byte, 32), 0600))
	if _, err := Open(root); err == nil {
		t.Fatal("wrong master accepted")
	}
}

func TestTokenRotationAndRestart(t *testing.T) {
	v, root := fixture(t)
	begin(t, v)
	v.Close()
	old := roleToken(t, root, "lab", "admin")
	next, err := RotateToken(root, "lab", "admin")
	must(t, err)
	reopened, err := Open(root)
	must(t, err)
	defer reopened.Close()
	h := reopened.Handler()
	if send(h, "GET", "state", old, "").Code != 401 {
		t.Fatal("old token")
	}
	if w := send(h, "GET", "state", next, ""); w.Code != 200 || !strings.Contains(w.Body.String(), "relay") {
		t.Fatal("restart")
	}
}

func TestAuditWindow(t *testing.T) {
	x := tenant{Totals: map[string]uint64{}}
	for i := range eventLimit + 5 {
		x.record("admin", "create", fmt.Sprint(i))
	}
	if !ValidChain(x.Anchor, x.Events) || len(x.Events) != eventLimit {
		t.Fatal("rotation")
	}
	x.Events[1].Subject = "changed"
	if ValidChain(x.Anchor, x.Events) {
		t.Fatal("chain edit")
	}
}

func FuzzPacketParsing(f *testing.F) {
	k, err := generate(1)
	if err != nil {
		f.Fatal(err)
	}
	m := Manifest{"lab", "relay", "v1", 1, Dual, artifact()}
	bundle, err := k.sign(m)
	if err != nil {
		f.Fatal(err)
	}
	trust := k.Public.trust(m.Org, m.Project)
	f.Add(bundle, trust)
	f.Add("", "")
	f.Add("\n\n", "bad")
	f.Fuzz(func(t *testing.T, b, p string) {
		if err := Verify(b, p, m); err == nil {
			parsed, err := Inspect(b)
			if err != nil || parsed != m {
				t.Fatal("unexpected metadata")
			}
		}
	})
}

func TestPersistenceFailureIsNotAcknowledged(t *testing.T) {
	v, root := fixture(t)
	begin(t, v)
	// Simulate an unavailable volume, then reattach it and check the original state.
	dir := filepath.Join(root, "vault")
	path := v.path("lab")
	must(t, os.Rename(path, filepath.Join(dir, "hold")))
	_, err := invoke(t, v, "admin", "rotate", Input{Project: "relay", Epoch: 1})
	if err == nil {
		t.Fatal("acknowledged unavailable storage")
	}
	must(t, os.Rename(filepath.Join(dir, "hold"), path))
	x, err := v.load("lab")
	must(t, err)
	if len(x.Projects["relay"].Keys) != 1 || x.Totals["rotate"] != 0 {
		t.Fatal("partial change")
	}
}

func TestPublicInventory(t *testing.T) {
	v, root := fixture(t)
	begin(t, v)
	h := v.Handler()
	reader := roleToken(t, root, "lab", "auditor")
	w := send(h, "GET", "cbom", reader, "")
	var bom struct {
		Components []object `json:"components"`
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &bom))
	if len(bom.Components) != 5 {
		t.Fatal("inventory length")
	}
	x, err := v.load("lab")
	must(t, err)
	pair := x.Projects["relay"].Keys[0]
	for _, field := range []string{"ML-DSA-65", "Ed25519", sum(pair.Public.Ed), sum(pair.Public.ML)} {
		if !strings.Contains(w.Body.String(), field) {
			t.Fatal("missing public identifier")
		}
	}
	if strings.Contains(w.Body.String(), b64.EncodeToString(pair.MLSeed)) {
		t.Fatal("seed exported")
	}
	if !strings.Contains(send(h, "GET", "metrics", reader, "").Body.String(), `qforge_policy_projects{policy="dual"} 1`) {
		t.Fatal("metrics")
	}
}

func TestStrictMetadata(t *testing.T) {
	f := artifact()
	f.Size = 0
	b, err := json.Marshal(Input{"relay", "v1", 1, Dual, &f, ""})
	must(t, err)
	if _, err = parse(b, "request"); err != nil {
		t.Fatal(err)
	}
	for _, mutant := range []string{
		strings.Replace(string(b), `"size":0,`, "", 1),
		strings.Replace(string(b), `"size":0`, `"size":null`, 1),
		strings.Replace(string(b), `"size":0`, `"size":-1`, 1),
		strings.Replace(string(b), `"size":0`, `"size":9007199254740992`, 1),
		strings.Replace(string(b), "app.jar", "../app.jar", 1),
		strings.Replace(string(b), "app.jar", "a\\nb.jar", 1),
	} {
		if _, err = parse([]byte(mutant), "request"); err == nil {
			t.Fatal("malformed input accepted")
		}
	}
}

func TestCreationNamesAndConflicts(t *testing.T) {
	v, root := fixture(t)
	h := v.Handler()
	token := roleToken(t, root, "lab", "admin")
	create := func(name string, code int) string {
		t.Helper()
		b, err := json.Marshal(Input{Project: name, Policy: Dual})
		must(t, err)
		w := send(h, "POST", "create", token, string(b))
		if w.Code != code {
			t.Fatalf("%q returned %d: %s", name, w.Code, w.Body.String())
		}
		var data map[string]any
		must(t, json.Unmarshal(w.Body.Bytes(), &data))
		if code == 200 {
			return data["project"].(string)
		}
		return data["error"].(string)
	}
	for _, tc := range []struct{ name, id string }{
		{" Relay LLM Gateway ", "relay-llm-gateway"}, {"QForge", "qforge"}, {"App_1.0", "app-1-0"},
		{"2027 Demo", "p-2027-demo"}, {"old--id-", "old--id-"},
		{strings.Repeat("a", 40), strings.Repeat("a", 40)},
	} {
		if got := create(tc.name, 200); got != tc.id {
			t.Fatalf("%q became %q", tc.name, got)
		}
		if create(tc.id, 409) != "project_exists" {
			t.Fatal("wrong duplicate response")
		}
	}
	for _, name := range []string{"..", "  ", "a/b", "a\nb", "<project>", strings.Repeat("x", 41)} {
		if create(name, 400) != "invalid_project_name" {
			t.Fatal("wrong invalid-name response")
		}
	}
	code := send(h, "POST", "rotate", token, `{"project":"QForge","epoch":1}`).Code
	if code != 400 {
		t.Fatal("existing IDs must match exactly")
	}
	x, err := v.load("lab")
	must(t, err)
	if x.Totals["create"] != 6 || len(x.Projects) != 6 {
		t.Fatal("duplicate changes persisted")
	}
}

func TestConcurrentCreate(t *testing.T) {
	v, _ := fixture(t)
	var wg sync.WaitGroup
	var won atomic.Int32
	for _, name := range []string{"My App", "my-app", "MY_APP", "my.app"} {
		wg.Go(func() {
			_, err := invoke(t, v, "admin", "create", Input{Project: name, Policy: Dual})
			if err == nil {
				won.Add(1)
			} else if err != projectExists {
				t.Errorf("unexpected %v", err)
			}
		})
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatal("expected exactly one project")
	}
}
