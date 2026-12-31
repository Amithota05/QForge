package forge

import (
	"encoding/json/v2"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const maxProjects = 64
const maxReleases = 2000
const maxKeys = 512

type release struct {
	Info   Summary
	Bundle string
}

type project struct {
	Policy   string
	Keys     []keypair
	Releases map[string]*release
}

func (p *project) current() *keypair { return &p.Keys[len(p.Keys)-1] }
func (p *project) retire() {
	k := p.current()
	k.Public.Phase = "retired"
	clear(k.EdSeed)
	clear(k.MLSeed)
	k.EdSeed = nil
	k.MLSeed = nil
	for _, r := range p.Releases {
		if r.Info.Phase == "pending" {
			r.Info.Phase = "stale"
		}
	}
}

type Summary struct {
	Manifest  Manifest  `json:"manifest"`
	Phase     string    `json:"phase"`
	Requested time.Time `json:"requested"`
	Reviewed  time.Time `json:"reviewed,omitzero"`
}
type ProjectInfo struct {
	Project string `json:"project"`
	Policy  string `json:"policy"`
	Keys    []Key  `json:"keys"`
}
type State struct {
	Org      string            `json:"org"`
	Role     string            `json:"role"`
	Projects []ProjectInfo     `json:"projects"`
	Releases []Summary         `json:"releases"`
	Events   []Event           `json:"events"`
	Totals   map[string]uint64 `json:"totals"`
}
type Audit struct {
	Anchor string  `json:"anchor"`
	Events []Event `json:"events"`
}

func (t *tenant) view(role string) State {
	s := State{Org: t.Org, Role: role, Totals: t.Totals, Events: t.Events[max(0, len(t.Events)-50):]}
	for id, p := range t.Projects {
		pi := ProjectInfo{Project: id, Policy: p.Policy}
		for _, k := range p.Keys {
			pi.Keys = append(pi.Keys, k.Public)
		}
		s.Projects = append(s.Projects, pi)
		for _, r := range p.Releases {
			s.Releases = append(s.Releases, r.Info)
		}
	}
	sort.Slice(s.Projects, func(i, j int) bool { return s.Projects[i].Project < s.Projects[j].Project })
	sort.Slice(s.Releases, func(i, j int) bool { return s.Releases[i].Requested.After(s.Releases[j].Requested) })
	return s
}

type Input struct {
	Project string    `json:"project"`
	Version string    `json:"version,omitzero"`
	Epoch   int       `json:"epoch,omitzero"`
	Policy  string    `json:"policy,omitzero"`
	File    *Artifact `json:"file,omitzero"`
	Bundle  string    `json:"bundle,omitzero"`
}

type Result struct {
	Project string `json:"project,omitzero"`
	Status  string `json:"status"`
	Epoch   int    `json:"epoch,omitzero"`
	Bundle  string `json:"bundle,omitzero"`
	Trust   string `json:"trust,omitzero"`
}

type failure struct {
	status int
	code   string
}

func (f failure) Error() string { return f.code }

var (
	projectExists  = failure{409, "project_exists"}
	versionExists  = failure{409, "version_reserved"}
	invalidProject = failure{400, "invalid_project_name"}
	invalidVersion = failure{400, "invalid_version"}
	invalidFile    = failure{400, "invalid_artifact"}
	invalidPolicy  = failure{400, "invalid_policy"}
	bad            = failure{400, "invalid_input"}
	conflict       = failure{409, "state_conflict"}
	missing        = failure{404, "not_found"}
	full           = failure{409, "capacity_reached"}
	invalid        = failure{422, "verification_failed"}
	forbidden      = failure{403, "role_forbidden"}
)

type rule struct {
	role   string
	fields []string
}

var routes = map[string]rule{
	"create":  {"admin", []string{"project", "policy"}},
	"policy":  {"admin", []string{"project", "policy", "epoch"}},
	"rotate":  {"admin", []string{"project", "epoch"}},
	"revoke":  {"admin", []string{"project", "epoch"}},
	"request": {"developer", []string{"project", "version", "file", "policy", "epoch"}},
	"approve": {"approver", []string{"project", "version", "file", "policy", "epoch"}},
	"reject":  {"approver", []string{"project", "version"}},
	"fetch":   {"", []string{"project", "version"}},
	"trust":   {"", []string{"project", "epoch"}},
	"check":   {"", []string{"project", "version", "file", "policy", "bundle"}},
}

var (
	projectName       = regexp.MustCompile("^[a-zA-Z0-9._ -]+$")
	projectSeparators = regexp.MustCompile("[ ._]+")
)

// Normalize a new project's name once. Existing project IDs and signed metadata
// are always matched exactly. Never truncate an ID or silently reuse a project.
func newProjectID(name string) (string, error) {
	if len(name) > 120 || !projectName.MatchString(name) {
		return "", invalidProject
	}
	id := strings.ToLower(strings.Trim(name, " "))
	if !slug.MatchString(id) {
		id = strings.Trim(projectSeparators.ReplaceAllString(id, "-"), "-")
		if len(id) > 0 && id[0] >= '0' && id[0] <= '9' {
			id = "p-" + id
		}
	}
	if !slug.MatchString(id) {
		return "", invalidProject
	}
	return id, nil
}

// json/v2 rejects duplicate names, invalid UTF-8 and trailing data. Disallow
// unknown or missing fields as well, including nulls in nested file metadata.
func parse(body []byte, action string) (Input, error) {
	r := routes[action]
	var in Input
	var fields map[string]any
	if json.Unmarshal(body, &in, json.RejectUnknownMembers(true)) != nil || json.Unmarshal(body, &fields) != nil || len(fields) != len(r.fields) {
		return in, bad
	}
	for _, key := range r.fields {
		if fields[key] == nil {
			return in, bad
		}
		switch key {
		case "project":
			if action == "create" {
				id, err := newProjectID(in.Project)
				if err != nil {
					return in, err
				}
				in.Project = id
			} else if !slug.MatchString(in.Project) {
				return in, invalidProject
			}
		case "epoch":
			if in.Epoch < 1 || in.Epoch > maxKeys {
				return in, bad
			}
		case "policy":
			if !policyOK(in.Policy) {
				return in, invalidPolicy
			}
		case "version":
			if !version.MatchString(in.Version) {
				return in, invalidVersion
			}
		case "file":
			file, ok := fields[key].(map[string]any)
			if !ok || file["size"] == nil || in.File == nil || !in.File.valid() {
				return in, invalidFile
			}
		}
	}
	return in, nil
}

func (t *tenant) capacity() (int, int) {
	keys, releases := 0, 0
	for _, p := range t.Projects {
		keys += len(p.Keys)
		releases += len(p.Releases)
	}
	return keys, releases
}

func (t *tenant) apply(action string, in Input) (Result, error) {
	id := in.Project
	p := t.Projects[id]
	if action == "create" {
		if p != nil {
			return Result{}, projectExists
		}
		keys, _ := t.capacity()
		if len(t.Projects) >= maxProjects || keys >= maxKeys {
			return Result{}, full
		}
		key, err := generate(1)
		if err != nil {
			return Result{}, err
		}
		t.Projects[id] = &project{in.Policy, []keypair{key}, map[string]*release{}}
		return Result{Status: "created", Epoch: 1, Project: id}, nil
	}
	if p == nil {
		return Result{}, missing
	}
	epoch := p.current().Public.Epoch
	if in.Epoch > epoch {
		return Result{}, conflict
	}
	r := p.Releases[in.Version]
	switch action {
	case "rotate", "policy", "revoke":
		if action == "revoke" && in.Epoch < epoch {
			k := &p.Keys[in.Epoch-1]
			if k.Public.Phase == "revoked" {
				return Result{}, conflict
			}
			k.Public.Phase = "revoked"
			return Result{Status: "revoked", Epoch: in.Epoch}, nil
		}
		if epoch != in.Epoch || (action == "policy" && in.Policy == p.Policy) {
			return Result{}, conflict
		}
		keys, _ := t.capacity()
		if keys >= maxKeys {
			// Emergency revocation must work even when no replacement fits.
			if action != "revoke" || p.current().Public.Phase != "active" {
				return Result{}, full
			}
			p.retire()
			p.current().Public.Phase = "revoked"
			return Result{Status: "revoked", Epoch: epoch}, nil
		}
		next, err := generate(epoch + 1)
		if err != nil {
			return Result{}, err
		}
		p.retire()
		if action == "revoke" {
			p.current().Public.Phase = "revoked"
		}
		if action == "policy" {
			p.Policy = in.Policy
		}
		p.Keys = append(p.Keys, next)
		return Result{Status: action + "-complete", Epoch: epoch + 1}, nil
	case "trust":
		key := p.Keys[in.Epoch-1].Public
		if key.Phase == "revoked" {
			return Result{}, conflict
		}
		return Result{Status: "exported", Epoch: in.Epoch, Trust: key.trust(t.Org, id)}, nil
	case "request":
		if r != nil {
			return Result{}, versionExists
		}
		if p.Policy != in.Policy || epoch != in.Epoch || p.current().Public.Phase != "active" {
			return Result{}, conflict
		}
		_, count := t.capacity()
		if count >= maxReleases {
			return Result{}, full
		}
		m := Manifest{t.Org, id, in.Version, epoch, p.Policy, *in.File}
		p.Releases[in.Version] = &release{Info: Summary{Manifest: m, Phase: "pending", Requested: time.Now().UTC()}}
		return Result{Status: "pending", Epoch: epoch}, nil
	}
	if r == nil {
		return Result{}, missing
	}
	m := r.Info.Manifest
	switch action {
	case "approve", "reject":
		if r.Info.Phase != "pending" || m.Epoch != epoch || m.Policy != p.Policy {
			return Result{}, conflict
		}
		if action == "reject" {
			r.Info.Phase = "rejected"
		} else {
			if *in.File != m.File || in.Epoch != epoch || in.Policy != m.Policy {
				return Result{}, conflict
			}
			signed, err := p.current().sign(m)
			if err != nil {
				return Result{}, err
			}
			r.Bundle = signed
			r.Info.Phase = "signed"
		}
		r.Info.Reviewed = time.Now().UTC()
		return Result{Status: r.Info.Phase, Epoch: epoch}, nil
	case "fetch":
		if r.Info.Phase != "signed" || p.Keys[m.Epoch-1].Public.Phase == "revoked" {
			return Result{}, conflict
		}
		return Result{Status: "signed", Bundle: r.Bundle, Epoch: m.Epoch}, nil
	case "check":
		k := p.Keys[m.Epoch-1].Public
		if r.Info.Phase != "signed" || k.Phase == "revoked" || p.Policy != in.Policy || m.Policy != in.Policy ||
			*in.File != m.File || r.Bundle != in.Bundle || Verify(in.Bundle, k.trust(t.Org, id), m) != nil {
			return Result{}, invalid
		}
		return Result{Status: "verified", Epoch: m.Epoch}, nil
	}
	return Result{}, bad
}

func (v *Vault) execute(user identity, action string, body []byte) (any, error) {
	var in Input
	if r, ok := routes[action]; ok {
		if r.role != "" && r.role != user.role {
			return nil, forbidden
		}
		var err error
		in, err = parse(body, action)
		if err != nil {
			return nil, err
		}
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	t, err := v.load(user.org)
	if err != nil {
		return nil, err
	}
	switch action {
	case "state":
		return t.view(user.role), nil
	case "audit":
		return Audit{t.Anchor, t.Events}, nil
	case "cbom":
		return cbom(t), nil
	case "metrics":
		return metrics(t), nil
	}
	result, err := t.apply(action, in)
	if err != nil && err != invalid {
		return nil, err
	}
	if !slices.Contains([]string{"fetch", "trust"}, action) {
		subject := in.Project
		if in.Version != "" {
			subject += "/" + in.Version
		}
		if in.Epoch != 0 {
			subject += fmt.Sprintf(" @%d", in.Epoch)
		}
		if in.Policy != "" {
			subject += " " + in.Policy
		}
		if in.File != nil {
			subject += " sha512=" + in.File.SHA
		}
		if err == invalid {
			action = "check-failed"
		}
		t.record(user.role, action, subject)
		if saveErr := v.save(t); saveErr != nil {
			return nil, saveErr
		}
	}
	return result, err
}
