// update-sign makes what the desktop app updates itself from (selfupdate).
//
//	update-sign keygen <key file>                       a new key; prints its public half for the spec
//	update-sign public <key file>                       the public half again
//	update-sign sign <key file> <version> <platform>=<installer>=<url>[=<url>...] ...   the manifest, on the standard output
//	update-sign check <spec> <manifest file>            what a build with this spec reads in it
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tsyrenov1987/farvater-core/selfupdate"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "update-sign:", err)
		os.Exit(1)
	}
}

func run(a []string) error {
	switch {
	case len(a) == 2 && a[0] == "keygen":
		return keygen(a[1])
	case len(a) == 2 && a[0] == "public":
		k, err := load(a[1])
		if err != nil {
			return err
		}
		return public(k)
	case len(a) >= 4 && a[0] == "sign":
		k, err := load(a[1])
		if err != nil {
			return err
		}
		return sign(k, a[2], a[3:])
	case len(a) == 3 && a[0] == "check":
		b, err := os.ReadFile(a[2])
		if err != nil {
			return err
		}
		m, err := selfupdate.VerifyFor(a[1], string(b))
		if err != nil {
			return err
		}
		out, _ := json.MarshalIndent(m, "", "  ")
		fmt.Println(string(out))
		return nil
	}
	return errors.New("keygen, public, sign or check; see the top of main.go")
}

func keygen(path string) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return err
	}
	// Never over a key that is there: the apps out in the world know only it.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := errors.Join(pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der}), f.Close()); err != nil {
		return err
	}
	return public(k)
}

func load(path string) (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p, _ := pem.Decode(b)
	if p == nil {
		return nil, errors.New("not a PEM key")
	}
	k, err := x509.ParsePKCS8PrivateKey(p.Bytes)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("not an ECDSA key")
	}
	return ec, nil
}

func public(k *ecdsa.PrivateKey) error {
	der, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		return err
	}
	fmt.Println(base64.StdEncoding.EncodeToString(der))
	return nil
}

func sign(k *ecdsa.PrivateKey, version string, items []string) error {
	m := selfupdate.Manifest{Version: version, Files: map[string]selfupdate.File{}}
	for _, it := range items {
		p := strings.Split(it, "=")
		if len(p) < 3 {
			return fmt.Errorf("%s: want platform=file=url", it)
		}
		f, err := os.Open(p[1])
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		m.Files[p[0]] = selfupdate.File{URLs: p[2:], Size: n, SHA256: hex.EncodeToString(h.Sum(nil))}
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(b)
	sig, err := ecdsa.SignASN1(rand.Reader, k, sum[:])
	if err != nil {
		return err
	}
	blob := base64.RawURLEncoding.EncodeToString(b) + "." + base64.RawURLEncoding.EncodeToString(sig)
	if _, err := selfupdate.Verify(blob, &k.PublicKey); err != nil {
		return fmt.Errorf("the app would not take it: %w", err)
	}
	fmt.Println(blob)
	return nil
}
