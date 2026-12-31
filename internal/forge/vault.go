package forge

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

const vaultLimit = 32 << 20
const eventLimit = 2000

var roles = []string{"admin", "developer", "approver", "auditor"}
var errVault = errors.New("vault unavailable or damaged")

type Event struct {
	Seq     uint64    `json:"seq"`
	Time    time.Time `json:"time"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Subject string    `json:"subject"`
	Hash    string    `json:"hash"`
}

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func (e Event) hash(previous string) string {
	return sum(fmt.Appendf(nil, "%s\n%d\n%s\n%s\n%s\n%s\n", previous, e.Seq, e.Time.Format(time.RFC3339Nano), e.Actor, e.Action, e.Subject))
}

type tenant struct {
	Org      string
	Tokens   map[string]string
	Projects map[string]*project
	Events   []Event
	Anchor   string
	Totals   map[string]uint64
}

func (t *tenant) record(actor, action, subject string) {
	prev, seq := t.Anchor, uint64(0)
	if n := len(t.Events); n > 0 {
		prev = t.Events[n-1].Hash
		seq = t.Events[n-1].Seq
	}
	e := Event{seq + 1, time.Now().UTC(), actor, action, subject, ""}
	e.Hash = e.hash(prev)
	t.Events = append(t.Events, e)
	if len(t.Events) > eventLimit {
		t.Anchor = t.Events[0].Hash
		t.Events = t.Events[1:]
	}
	t.Totals[action]++
}

func ValidChain(anchor string, events []Event) bool {
	for i, e := range events {
		if (i > 0 && events[i-1].Seq+1 != e.Seq) || e.Hash != e.hash(anchor) {
			return false
		}
		anchor = e.Hash
	}
	return true
}

type identity struct{ org, role string }

type Vault struct {
	root  string
	guard *os.File
	mu    sync.Mutex
	users map[string]identity
	boxes map[string]cipher.AEAD
}

// Init never reuses an existing workspace. The master may be moved out of the workspace.
func Init(root, org string) error {
	if !slug.MatchString(org) {
		return errInvalid
	}
	if err := os.Mkdir(root, 0700); err != nil {
		return err
	}
	for _, name := range []string{"vault", "tokens"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			return err
		}
	}
	key := make([]byte, 32)
	rand.Read(key)
	defer clear(key)
	if err := writeNew(filepath.Join(root, "master"), key); err != nil {
		return err
	}
	return AddOrg(root, org)
}

func writeNew(name string, data []byte) error {
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(data); err != nil {
		return err
	}
	return f.Sync()
}

func master(root string) ([]byte, error) {
	path := os.Getenv("QFORGE_MASTER_FILE")
	if path == "" {
		path = filepath.Join(root, "master")
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) != 32 {
		return nil, errVault
	}
	return data, nil
}

func box(root, org string) (cipher.AEAD, error) {
	key, err := master(root)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	derived, err := hkdf.Key(sha256.New, key, nil, "QForge/v1/"+org, 32)
	if err != nil {
		return nil, err
	}
	defer clear(derived)
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func token() string {
	b := make([]byte, 32)
	rand.Read(b)
	return "qf_" + hex.EncodeToString(b)
}

func AddOrg(root, org string) error {
	if !slug.MatchString(org) {
		return errInvalid
	}
	v, err := openVault(root, true)
	if err != nil {
		return err
	}
	defer v.Close()
	if _, ok := v.boxes[org]; ok {
		return errors.New("organization exists")
	}
	v.boxes[org], err = box(root, org)
	if err != nil {
		return err
	}
	dir := filepath.Join(root, "tokens", org)
	if err = os.Mkdir(dir, 0700); err != nil {
		return err
	}
	t := &tenant{Org: org, Tokens: map[string]string{}, Projects: map[string]*project{}, Totals: map[string]uint64{}}
	for _, role := range roles {
		value := token()
		if err = writeNew(filepath.Join(dir, role), []byte(value)); err != nil {
			return err
		}
		t.Tokens[role] = sum([]byte(value))
	}
	t.record("owner", "initialized", org)
	return v.save(t)
}

// RotateToken runs with the service stopped. It returns the new secret once.
func RotateToken(root, org, role string) (string, error) {
	if !slug.MatchString(org) || !slices.Contains(roles, role) {
		return "", errInvalid
	}
	v, err := Open(root)
	if err != nil {
		return "", err
	}
	defer v.Close()
	t, err := v.load(org)
	if err != nil {
		return "", err
	}
	value := token()
	t.Tokens[role] = sum([]byte(value))
	t.record("owner", "token-rotated", role)
	if err = v.save(t); err != nil {
		return "", err
	}
	return value, nil
}

func Open(root string) (*Vault, error) { return openVault(root, false) }

func openVault(root string, allowEmpty bool) (*Vault, error) {
	guard, err := lock(filepath.Join(root, "vault"))
	if err != nil {
		return nil, fmt.Errorf("cannot lock workspace (initialized and service stopped?): %w", err)
	}
	v := &Vault{root: root, guard: guard, users: map[string]identity{}, boxes: map[string]cipher.AEAD{}}
	success := false
	defer func() {
		if !success {
			v.Close()
		}
	}()
	entries, err := os.ReadDir(filepath.Join(root, "vault"))
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		org, found := strings.CutSuffix(entry.Name(), ".qfv")
		if !found {
			continue
		}
		if !slug.MatchString(org) || !entry.Type().IsRegular() {
			return nil, errVault
		}
		v.boxes[org], err = box(root, org)
		if err != nil {
			return nil, err
		}
		t, err := v.load(org)
		if err != nil {
			return nil, err
		}
		for _, role := range roles {
			id := t.Tokens[role]
			if _, exists := v.users[id]; exists || len(id) != 64 {
				return nil, errVault
			}
			v.users[id] = identity{org, role}
		}
	}
	if !allowEmpty && len(v.boxes) == 0 {
		return nil, errVault
	}
	success = true
	return v, nil
}

func (v *Vault) Close() error           { return v.guard.Close() }
func (v *Vault) path(org string) string { return filepath.Join(v.root, "vault", org+".qfv") }

func (v *Vault) load(org string) (*tenant, error) {
	aead, ok := v.boxes[org]
	if !ok {
		return nil, errVault
	}
	f, err := os.Open(v.path(org))
	if err != nil {
		return nil, errVault
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, vaultLimit+1))
	if err != nil || len(b) > vaultLimit || len(b) < aead.Overhead() {
		return nil, errVault
	}
	plain, err := aead.Open(nil, nil, b, []byte("QFV1/"+org))
	if err != nil {
		return nil, errVault
	}
	defer clear(plain)
	var t tenant
	if err = json.Unmarshal(plain, &t, json.RejectUnknownMembers(true)); err != nil || t.Org != org || !ValidChain(t.Anchor, t.Events) {
		return nil, errVault
	}
	return &t, nil
}

// A failed write never makes a partially updated in-memory transaction visible.
// Sync the replacement before the same-directory rename.
func (v *Vault) save(t *tenant) error {
	plain, err := json.Marshal(t)
	if err != nil {
		return err
	}
	defer clear(plain)
	aead := v.boxes[t.Org]
	if len(plain)+aead.Overhead() > vaultLimit {
		return errVault
	}
	data := aead.Seal(nil, nil, plain, []byte("QFV1/"+t.Org))
	path := v.path(t.Org)
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".pending-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}
