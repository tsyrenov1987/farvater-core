// Package selfupdate keeps the desktop app up to date. The service, which has
// the machine's rights already, finds a newer build, downloads and verifies it
// (Updater); when the person says so, a copy of the running service puts it in
// place, sees it work, and puts the old one back when it does not (Run).
package selfupdate

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// Spec names where the manifest is and who signs it. It is given at build
// time, like service.DoorSpec, as a comma-separated list of
//
//	url=https://host/file  an address of the manifest; tried in order
//	key=base64             the public half (PKIX DER) of the key signing it
//
// A build without it never updates itself.
var Spec string

// Manifest is what the signature covers.
type Manifest struct {
	Version string          `json:"version"`
	Files   map[string]File `json:"files"` // by platform, see Platform
}

// File is one installer: where it may be fetched from and what it must be.
type File struct {
	URLs   []string `json:"urls"`
	Size   int64    `json:"size"`
	SHA256 string   `json:"sha256"`
}

const maxFile = 1 << 30

var versionForm = regexp.MustCompile(`^\d{1,5}(\.\d{1,5}){1,3}$`)

type spec struct {
	urls []string
	key  *ecdsa.PublicKey
}

func parseSpec(s string) (spec, bool) {
	var out spec
	for _, item := range strings.Split(strings.TrimSpace(s), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(item), "=")
		switch k {
		case "url":
			out.urls = append(out.urls, v)
		case "key":
			der, _ := base64.StdEncoding.DecodeString(v)
			k, err := x509.ParsePKIXPublicKey(der)
			if pub, ok := k.(*ecdsa.PublicKey); err == nil && ok {
				out.key = pub
			}
		}
	}
	return out, len(out.urls) > 0 && out.key != nil
}

// VerifyFor opens a manifest as a build with this Spec does.
func VerifyFor(build, blob string) (*Manifest, error) {
	s, ok := parseSpec(build)
	if !ok {
		return nil, errors.New("not a spec")
	}
	return Verify(blob, s.key)
}

// Verify opens a manifest: base64url(JSON) + "." + base64url(ECDSA P-256
// SHA-256 signature, DER) of the bytes of the JSON.
func Verify(blob string, key *ecdsa.PublicKey) (*Manifest, error) {
	p, s, ok := strings.Cut(strings.TrimSpace(blob), ".")
	if !ok {
		return nil, errors.New("not a manifest")
	}
	payload, err := base64.RawURLEncoding.DecodeString(p)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	h := sha256.Sum256(payload)
	if !ecdsa.VerifyASN1(key, h[:], sig) {
		return nil, errors.New("the manifest's signature is not ours")
	}
	var m Manifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, err
	}
	if !versionForm.MatchString(m.Version) {
		return nil, errors.New("the manifest's version is not one")
	}
	for name, f := range m.Files {
		if b, err := hex.DecodeString(f.SHA256); err != nil || len(b) != sha256.Size || f.Size <= 0 || f.Size > maxFile || len(f.URLs) == 0 {
			return nil, errors.New("the manifest's file is incomplete: " + name)
		}
	}
	return &m, nil
}

// Newer: 1.0.50 over 1.0.49, 1.1 over 1.0.99. What is not a version (a
// development build) is neither newer nor older.
func Newer(candidate, current string) bool {
	if !versionForm.MatchString(candidate) || !versionForm.MatchString(current) {
		return false
	}
	a, b := strings.Split(candidate, "."), strings.Split(current, ".")
	at := func(p []string, i int) int {
		if i >= len(p) {
			return 0
		}
		n, _ := strconv.Atoi(p[i])
		return n
	}
	for i := 0; i < max(len(a), len(b)); i++ {
		if x, y := at(a, i), at(b, i); x != y {
			return x > y
		}
	}
	return false
}
