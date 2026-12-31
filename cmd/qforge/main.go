package main

import (
	"context"
	"encoding/json/v2"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"qforge/internal/forge"
)

const help = `QForge 1.0.1  |  release signing
  init [-org atelier]          Create a private workspace
  serve [-listen 127.0.0.1:8787] [-container]
  add-org -org NAME            Provision a tenant while stopped
  rotate-token -org NAME -role ROLE    Print replacement once while stopped
  create -project ID [-policy dual|pqc|classic]
  request|approve -project ID -version TAG -epoch N -file PATH [-policy dual]
  reject -project ID -version TAG
  policy|rotate|revoke -project ID -epoch N   (policy also takes -policy)
  fetch -project ID -version TAG -out FILE.qfs
  trust -project ID -epoch N -out FILE.qft
  check -project ID -version TAG -file PATH -bundle FILE.qfs [-policy dual]
  verify -org NAME -project ID -version TAG -file PATH -bundle FILE.qfs -trust FILE.qft [-policy dual]
  state | audit | cbom | hash -file PATH | bench [-n 200]

Online commands read QFORGE_TOKEN_FILE or QFORGE_TOKEN and QFORGE_URL.
Default server http://127.0.0.1:8787. Workspace .qforge or QFORGE_HOME.
Offline verify uses only a protected trust file and does not know current revocations.`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "qforge:", err)
		os.Exit(1)
	}
}

func env(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func run(args []string) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" {
		fmt.Println(help)
		return nil
	}
	op := args[0]
	fs := flag.NewFlagSet(op, flag.ContinueOnError)
	var in forge.Input
	org := fs.String("org", "", "expected organization")
	role := fs.String("role", "", "workspace role")
	addr := fs.String("listen", "127.0.0.1:8787", "listen address")
	container := fs.Bool("container", false, "allow non-loopback binding inside isolated container only")
	file := fs.String("file", "", "artifact")
	bundle := fs.String("bundle", "", "bundle")
	trust := fs.String("trust", "", "pinned public keys")
	out := fs.String("out", "", "new output path")
	count := fs.Int("n", 200, "benchmark iterations")
	fs.StringVar(&in.Project, "project", "", "project name")
	fs.StringVar(&in.Version, "version", "", "release tag")
	fs.IntVar(&in.Epoch, "epoch", 0, "key generation")
	fs.StringVar(&in.Policy, "policy", "", "signature policy")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errors.New("unexpected argument")
	}
	allowed := map[string]string{
		"init": "org", "serve": "listen container", "add-org": "org", "rotate-token": "org role",
		"hash": "file", "bench": "n", "state": "", "cbom": "", "audit": "", "create": "project policy",
		"request": "project version epoch policy file", "approve": "project version epoch policy file",
		"reject": "project version", "fetch": "project version out", "trust": "project epoch out",
		"policy": "project epoch policy", "rotate": "project epoch", "revoke": "project epoch",
		"check": "project version file bundle policy", "verify": "org project version file bundle trust policy",
	}
	flags, ok := allowed[op]
	if !ok {
		return errors.New("unknown command (see qforge help)")
	}
	var flagErr error
	fs.Visit(func(f *flag.Flag) {
		if !strings.Contains(" "+flags+" ", " "+f.Name+" ") {
			flagErr = fmt.Errorf("unexpected -%s for %s", f.Name, op)
		}
	})
	if flagErr != nil {
		return flagErr
	}
	root := env("QFORGE_HOME", ".qforge")
	switch op {
	case "init":
		if os.Getenv("QFORGE_MASTER_FILE") != "" {
			return errors.New("initialize before overriding QFORGE_MASTER_FILE")
		}
		if *org == "" {
			*org = "atelier"
		}
		if err := forge.Init(root, *org); err != nil {
			return err
		}
		fmt.Printf("Created %s. Protect the master and the four credentials in %s/tokens/%s/\n", root, root, *org)
		return nil
	case "serve":
		return serve(root, *addr, *container)
	case "add-org":
		return forge.AddOrg(root, *org)
	case "rotate-token":
		t, err := forge.RotateToken(root, *org, *role)
		if err == nil {
			fmt.Println(t)
		}
		return err
	case "bench":
		return bench(*count)
	case "policy":
		if in.Policy == "" {
			return errors.New("set -policy explicitly")
		}
	case "create", "request", "approve", "check", "verify":
		if in.Policy == "" {
			in.Policy = forge.Dual
		}
	}
	switch op {
	case "request", "approve", "check", "verify", "hash":
		a, err := forge.Hash(*file)
		if err != nil {
			return err
		}
		if op == "hash" {
			return printJSON(a)
		}
		in.File = &a
	}
	if op == "check" || op == "verify" {
		b, err := packet(*bundle)
		if err != nil {
			return err
		}
		in.Bundle = b
		if op == "verify" {
			t, err := packet(*trust)
			if err != nil {
				return err
			}
			m, err := forge.Inspect(b)
			if err != nil {
				return err
			}
			expected := forge.Manifest{Org: *org, Project: in.Project, Version: in.Version, Epoch: m.Epoch, Policy: in.Policy, File: *in.File}
			if err = forge.Verify(b, t, expected); err != nil {
				return err
			}
			fmt.Printf("VERIFIED offline %s/%s %s epoch %d (%s)\n", *org, in.Project, in.Version, m.Epoch, in.Policy)
			return nil
		}
	}
	data, err := call(op, in)
	if err != nil {
		return err
	}
	if op == "trust" || op == "fetch" {
		var result forge.Result
		if err = json.Unmarshal(data, &result, json.RejectUnknownMembers(true)); err != nil {
			return err
		}
		contents := result.Bundle
		if op == "trust" {
			contents = result.Trust
		}
		if contents == "" {
			return errors.New("empty export")
		}
		f, err := os.OpenFile(*out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, writeErr := f.WriteString(contents)
		if err = f.Close(); err != nil {
			return err
		}
		return writeErr
	}
	if op == "audit" {
		var a forge.Audit
		if json.Unmarshal(data, &a) != nil || !forge.ValidChain(a.Anchor, a.Events) {
			return errors.New("audit chain inconsistent")
		}
	}
	_, err = fmt.Println(string(data))
	return err
}

func packet(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, forge.MaxPacket+1))
	if len(b) > forge.MaxPacket {
		return "", errors.New("file too large")
	}
	return string(b), err
}

func printJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Println(string(b))
	return err
}

func loopback(host string) bool { return net.ParseIP(host).IsLoopback() }

func call(op string, in forge.Input) ([]byte, error) {
	base := env("QFORGE_URL", "http://127.0.0.1:8787")
	u, err := url.Parse(base)
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" || u.Path != "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && loopback(u.Hostname()))) {
		return nil, errors.New("use an HTTPS origin or numeric loopback URL without trailing slash")
	}
	secret := os.Getenv("QFORGE_TOKEN")
	if path := os.Getenv("QFORGE_TOKEN_FILE"); path != "" {
		token, err := packet(path)
		if err != nil {
			return nil, err
		}
		secret = strings.TrimSpace(token)
	}
	if len(secret) != 67 || !strings.HasPrefix(secret, "qf_") {
		return nil, errors.New("set QFORGE_TOKEN_FILE or QFORGE_TOKEN")
	}
	method := "POST"
	var body io.Reader
	if op == "state" || op == "audit" || op == "cbom" {
		method = "GET"
	} else {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = strings.NewReader(string(b))
	}
	req, err := http.NewRequest(method, base+"/api/v1/"+op, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	client := http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d: %.150q", resp.StatusCode, b)
	}
	return b, nil
}

func serve(root, addr string, container bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || (!loopback(host) && !container) {
		return errors.New("bind to numeric loopback or use the isolated container profile")
	}
	v, err := forge.Open(root)
	if err != nil {
		return err
	}
	defer v.Close()
	s := &http.Server{Addr: addr, Handler: v.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 8192}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- s.ListenAndServe() }()
	fmt.Printf("QForge listening on %s\n", addr)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		grace, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		return s.Shutdown(grace)
	}
}
