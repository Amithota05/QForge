// Package forge provides the signing protocol and local release service.
package forge

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	Dual      = "dual"
	PQ        = "pqc"
	Classic   = "classic"
	MaxPacket = 16384
)

var (
	slug         = regexp.MustCompile("^[a-z][a-z0-9-]{0,39}$")
	version      = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$")
	filename     = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$")
	digest       = regexp.MustCompile("^[a-f0-9]{128}$")
	errInvalid   = errors.New("invalid release metadata")
	errSignature = errors.New("signature or trust check failed")
	b64          = base64.StdEncoding.Strict()
)

type Artifact struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	SHA  string `json:"sha512"`
}

func (a Artifact) valid() bool {
	return filename.MatchString(a.Name) && !strings.HasSuffix(a.Name, ".") && a.Size >= 0 && a.Size < 1<<53 && digest.MatchString(a.SHA)
}

// Hash streams the artifact without loading the release into memory.
func Hash(path string) (Artifact, error) {
	f, err := os.Open(path)
	if err != nil {
		return Artifact{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return Artifact{}, errors.New("regular file required")
	}
	h := sha512.New()
	size, err := io.Copy(h, f)
	if err != nil {
		return Artifact{}, err
	}
	a := Artifact{filepath.Base(path), size, hex.EncodeToString(h.Sum(nil))}
	if !a.valid() || size != info.Size() {
		return Artifact{}, errInvalid
	}
	return a, nil
}

type Manifest struct {
	Org     string   `json:"org"`
	Project string   `json:"project"`
	Version string   `json:"version"`
	Epoch   int      `json:"epoch"`
	Policy  string   `json:"policy"`
	File    Artifact `json:"file"`
}

func policyOK(s string) bool { return s == Dual || s == PQ || s == Classic }
func (m Manifest) valid() bool {
	return slug.MatchString(m.Org) && slug.MatchString(m.Project) && version.MatchString(m.Version) &&
		m.Epoch > 0 && m.Epoch <= 999999 && policyOK(m.Policy) && m.File.valid()
}

// The nine ASCII lines, including the final LF, form the exact signed bytes.
func (m Manifest) message() []byte {
	return fmt.Appendf(nil, "QFORGE-SIGN-V1\n%s\n%s\n%s\n%d\n%s\n%s\n%d\n%s\n",
		m.Org, m.Project, m.Version, m.Epoch, m.Policy, m.File.Name, m.File.Size, m.File.SHA)
}

type Key struct {
	Epoch   int       `json:"epoch"`
	Phase   string    `json:"phase"`
	Created time.Time `json:"created"`
	Ed      []byte    `json:"ed25519"`
	ML      []byte    `json:"mlDsa65"`
}

type keypair struct {
	Public Key
	EdSeed []byte
	MLSeed []byte
}

func generate(epoch int) (keypair, error) {
	ed, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return keypair{}, err
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return keypair{}, err
	}
	edDER, err := x509.MarshalPKIXPublicKey(ed)
	if err != nil {
		return keypair{}, err
	}
	mlDER, err := x509.MarshalPKIXPublicKey(ml.PublicKey())
	if err != nil {
		return keypair{}, err
	}
	return keypair{Key{epoch, "active", time.Now().UTC(), edDER, mlDER}, sk.Seed(), ml.Bytes()}, nil
}

func (k Key) trust(org, project string) string {
	return fmt.Sprintf("QFORGE-TRUST-V1\n%s\n%s\n%d\n%s\n%s\n", org, project, k.Epoch, b64.EncodeToString(k.Ed), b64.EncodeToString(k.ML))
}

func (k keypair) sign(m Manifest) (string, error) {
	if !m.valid() || k.Public.Epoch != m.Epoch || k.Public.Phase != "active" || len(k.EdSeed) != 32 || len(k.MLSeed) != 32 {
		return "", errInvalid
	}
	msg := m.message()
	ed, ml := "-", "-"
	if m.Policy != PQ {
		ed = b64.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(k.EdSeed), msg))
	}
	if m.Policy != Classic {
		sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), k.MLSeed)
		if err != nil {
			return "", err
		}
		sig, err := sk.Sign(rand.Reader, msg, nil)
		if err != nil {
			return "", err
		}
		ml = b64.EncodeToString(sig)
	}
	bundle := string(msg) + ed + "\n" + ml + "\n"
	if err := Verify(bundle, k.Public.trust(m.Org, m.Project), m); err != nil {
		return "", err
	}
	return bundle, nil
}

func decode(s string) ([]byte, error) {
	p, err := b64.DecodeString(s)
	if err != nil || len(p) == 0 || b64.EncodeToString(p) != s {
		return nil, errSignature
	}
	return p, nil
}

func packet(s string, lines int) ([]string, error) {
	if len(s) > MaxPacket || !strings.HasSuffix(s, "\n") || strings.ContainsRune(s, '\r') || strings.Count(s, "\n") != lines {
		return nil, errInvalid
	}
	return strings.Split(s[:len(s)-1], "\n"), nil
}

// Inspect reads untrusted metadata. Call Verify with independently supplied expectations.
func Inspect(bundle string) (Manifest, error) {
	fields, err := packet(bundle, 11)
	if err != nil {
		return Manifest{}, err
	}
	epoch, e1 := strconv.Atoi(fields[4])
	n, e2 := strconv.ParseInt(fields[7], 10, 64)
	m := Manifest{fields[1], fields[2], fields[3], epoch, fields[5], Artifact{fields[6], n, fields[8]}}
	if e1 != nil || e2 != nil || !m.valid() || !bytes.HasPrefix([]byte(bundle), m.message()) {
		return Manifest{}, errInvalid
	}
	return m, nil
}

// Verify has no online dependencies. Trust must come from a separate, protected channel.
func Verify(bundle, trust string, expected Manifest) error {
	m, err := Inspect(bundle)
	if err != nil || m != expected {
		return errInvalid
	}
	t, err := packet(trust, 6)
	if err != nil || t[0] != "QFORGE-TRUST-V1" || t[1] != m.Org || t[2] != m.Project || t[3] != strconv.Itoa(m.Epoch) {
		return errSignature
	}
	e, err := decode(t[4])
	if err != nil {
		return err
	}
	p, err := decode(t[5])
	if err != nil {
		return err
	}
	pk, err := x509.ParsePKIXPublicKey(e)
	if err != nil {
		return errSignature
	}
	ed, ok := pk.(ed25519.PublicKey)
	if !ok {
		return errSignature
	}
	pk, err = x509.ParsePKIXPublicKey(p)
	if err != nil {
		return errSignature
	}
	ml, ok := pk.(*mldsa.PublicKey)
	if !ok || ml.Parameters() != mldsa.MLDSA65() {
		return errSignature
	}
	fields, _ := packet(bundle, 11)
	if (fields[9] == "-") != (m.Policy == PQ) || (fields[10] == "-") != (m.Policy == Classic) {
		return errSignature
	}
	if m.Policy != PQ {
		sig, err := decode(fields[9])
		if err != nil || !ed25519.Verify(ed, m.message(), sig) {
			return errSignature
		}
	}
	if m.Policy != Classic {
		sig, err := decode(fields[10])
		if err != nil || mldsa.Verify(ml, m.message(), sig, nil) != nil {
			return errSignature
		}
	}
	return nil
}
