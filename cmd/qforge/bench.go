package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"time"
)

func bench(n int) error {
	if n < 10 || n > 10000 {
		return errors.New("use -n 10..10000")
	}
	fmt.Printf("# %s %s/%s n=%d single worker, microseconds, 256-byte payload\n", runtime.Version(), runtime.GOOS, runtime.GOARCH, n)
	fmt.Println("algorithm,signature_bytes,keygen_once_us,sign_p50_us,sign_p95_us,sign_p99_us,verify_p50_us,verify_p95_us,verify_p99_us")
	msg := make([]byte, 256)
	rand.Read(msg)
	for _, name := range []string{"Ed25519", "ECDSA-P256", "RSA-PSS-3072", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		var sk crypto.Signer
		var err error
		start := time.Now()
		switch name {
		case "Ed25519":
			_, sk, err = ed25519.GenerateKey(rand.Reader)
		case "RSA-PSS-3072":
			sk, err = rsa.GenerateKey(rand.Reader, 3072)
		case "ECDSA-P256":
			sk, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		default:
			param := map[string]mldsa.Parameters{"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87()}[name]
			sk, err = mldsa.GenerateKey(param)
		}
		if err != nil {
			return err
		}
		generation := time.Since(start)
		pk := sk.Public()
		signs, checks := make([]int64, n), make([]int64, n)
		size := 0
		for i := -5; i < n; i++ {
			start = time.Now()
			var opts crypto.SignerOpts = crypto.Hash(0)
			input := msg
			if name == "RSA-PSS-3072" || name == "ECDSA-P256" {
				hash := sha256.Sum256(msg)
				input = hash[:]
				opts = crypto.SHA256
				if name == "RSA-PSS-3072" {
					opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
				}
			}
			sig, err := sk.Sign(rand.Reader, input, opts)
			if err != nil {
				return err
			}
			elapsed := time.Since(start)
			size = len(sig)
			start = time.Now()
			valid := false
			switch key := pk.(type) {
			case ed25519.PublicKey:
				valid = ed25519.Verify(key, msg, sig)
			case *mldsa.PublicKey:
				valid = mldsa.Verify(key, msg, sig, nil) == nil
			case *ecdsa.PublicKey:
				h := sha256.Sum256(msg)
				valid = ecdsa.VerifyASN1(key, h[:], sig)
			case *rsa.PublicKey:
				h := sha256.Sum256(msg)
				valid = rsa.VerifyPSS(key, crypto.SHA256, h[:], sig, opts.(*rsa.PSSOptions)) == nil
			}
			if !valid {
				return errors.New("benchmark verification failed")
			}
			if i >= 0 {
				signs[i] = elapsed.Nanoseconds()
				checks[i] = time.Since(start).Nanoseconds()
			}
		}
		fmt.Printf("%s,%d,%d", name, size, generation.Microseconds())
		for _, samples := range [][]int64{signs, checks} {
			slices.Sort(samples)
			for _, p := range []int{50, 95, 99} {
				fmt.Printf(",%.2f", float64(samples[(n*p+99)/100-1])/1000)
			}
		}
		fmt.Println()
	}
	return nil
}
