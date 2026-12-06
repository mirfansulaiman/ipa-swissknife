package main

import (
	"bytes"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func testSealer(t *testing.T, b byte) *sealer {
	t.Helper()
	s, err := newSealer(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestKeychainIsEncryptedAndRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.enc")
	k, err := openKeychain(testSealer(t, 1), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Set("account", []byte("hunter2-token")); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("hunter2")) {
		t.Fatal("secret is on disk in the clear")
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", info.Mode().Perm())
	}
	again, err := openKeychain(testSealer(t, 1), path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := again.Get("account")
	if err != nil || string(got) != "hunter2-token" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestWrongKeyAndTamperingAreRejected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.enc")
	k, _ := openKeychain(testSealer(t, 1), path)
	_ = k.Set("a", []byte("v"))
	if _, err := openKeychain(testSealer(t, 2), path); err == nil {
		t.Fatal("wrong key accepted")
	}
	raw, _ := os.ReadFile(path)
	raw[len(raw)-1] ^= 0xff
	_ = os.WriteFile(path, raw, 0o600)
	if _, err := openKeychain(testSealer(t, 1), path); err == nil {
		t.Fatal("tampered file accepted")
	}
}

func TestWipeRemovesKeychainAndCookies(t *testing.T) {
	dir := t.TempDir()
	s := testSealer(t, 3)
	kp, jp := filepath.Join(dir, "session.enc"), filepath.Join(dir, "cookies.enc")
	k, _ := openKeychain(s, kp)
	_ = k.Set("account", []byte("x"))
	j, _ := openJar(s, jp, func() http.CookieJar { c, _ := cookiejar.New(nil); return c })
	u, _ := url.Parse("https://buy.itunes.apple.com/")
	j.SetCookies(u, []*http.Cookie{{Name: "mz_at", Value: "secret-cookie"}})
	if err := j.Save(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(jp)
	if bytes.Contains(raw, []byte("secret-cookie")) {
		t.Fatal("cookie on disk in the clear")
	}
	reopened, _ := openJar(s, jp, func() http.CookieJar { c, _ := cookiejar.New(nil); return c })
	if len(reopened.Cookies(u)) != 1 {
		t.Fatal("cookie did not survive a restart")
	}
	if err := errJoin(k.wipe(), j.wipe()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{kp, jp} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("%s still exists", p)
		}
	}
}

func errJoin(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
