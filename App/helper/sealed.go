package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	"github.com/byteness/keyring"
)

// Everything this helper persists goes through seal: AES-256-GCM, a fresh nonce
// per write, mode 0600. The key comes from the parent process and is never
// written by this helper.
type sealer struct{ aead cipher.AEAD }

func newSealer(key []byte) (*sealer, error) {
	if len(key) != 32 {
		return nil, errors.New("session key must be 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sealer{aead}, nil
}

func (s *sealer) writeFile(path string, plain []byte) error {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	out := s.aead.Seal(nonce, nonce, plain, []byte(filepath.Base(path)))
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readFile returns (nil, nil) when the file does not exist. A file that fails
// authentication (wrong key, tampering) is reported, not silently discarded.
func (s *sealer) readFile(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	n := s.aead.NonceSize()
	if len(raw) < n {
		return nil, errors.New("session file is truncated")
	}
	return s.aead.Open(nil, raw[:n], raw[n:], []byte(filepath.Base(path)))
}

// sealedKeychain implements ipatool's keychain.Keychain on one encrypted file.
type sealedKeychain struct {
	mu    sync.Mutex
	s     *sealer
	path  string
	items map[string][]byte
}

func openKeychain(s *sealer, path string) (*sealedKeychain, error) {
	k := &sealedKeychain{s: s, path: path, items: map[string][]byte{}}
	plain, err := s.readFile(path)
	if err != nil {
		return nil, err
	}
	if plain != nil {
		if err := json.Unmarshal(plain, &k.items); err != nil {
			return nil, err
		}
	}
	return k, nil
}

func (k *sealedKeychain) save() error {
	plain, err := json.Marshal(k.items)
	if err != nil {
		return err
	}
	return k.s.writeFile(k.path, plain)
}

func (k *sealedKeychain) Get(key string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.items[key]
	if !ok {
		return nil, keyring.ErrKeyNotFound
	}
	return append([]byte(nil), v...), nil
}

func (k *sealedKeychain) Set(key string, data []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.items[key] = append([]byte(nil), data...)
	return k.save()
}

func (k *sealedKeychain) Remove(key string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.items, key)
	return k.save()
}

func (k *sealedKeychain) wipe() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.items = map[string][]byte{}
	return os.Remove(k.path)
}

// sealedJar is an in-memory cookie jar that records what it was given so the
// whole set can be written encrypted. The standard jar cannot be enumerated.
type sealedJar struct {
	mu    sync.Mutex
	inner http.CookieJar
	log   []jarEntry
	s     *sealer
	path  string
}

type jarEntry struct {
	URL     string
	Cookies []*http.Cookie
}

func openJar(s *sealer, path string, newInner func() http.CookieJar) (*sealedJar, error) {
	j := &sealedJar{inner: newInner(), s: s, path: path}
	plain, err := s.readFile(path)
	if err != nil {
		return nil, err
	}
	if plain != nil {
		if err := json.Unmarshal(plain, &j.log); err != nil {
			return nil, err
		}
		for _, e := range j.log {
			if u, err := url.Parse(e.URL); err == nil {
				j.inner.SetCookies(u, e.Cookies)
			}
		}
	}
	return j, nil
}

func (j *sealedJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.inner.SetCookies(u, cookies)
	j.log = append(j.log, jarEntry{URL: u.String(), Cookies: cookies})
	if len(j.log) > 500 {
		j.log = j.log[len(j.log)-500:]
	}
}

func (j *sealedJar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.inner.Cookies(u)
}

func (j *sealedJar) Save() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	plain, err := json.Marshal(j.log)
	if err != nil {
		return err
	}
	return j.s.writeFile(j.path, plain)
}

func (j *sealedJar) wipe() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.log = nil
	err := os.Remove(j.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
