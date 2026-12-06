// appstore-helper: App Store search, login, purchase and download for IPA Swissknife.
// Speaks newline-delimited JSON on stdin/stdout. Built on ipatool's pkg/appstore
// (MIT), which owns Apple's private protocol; this file owns sessions and IPC.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/majd/ipatool/v2/pkg/appstore"
	"github.com/majd/ipatool/v2/pkg/util/machine"
	"github.com/majd/ipatool/v2/pkg/util/operatingsystem"
	"github.com/schollz/progressbar/v3"
)

type request struct {
	ID        int    `json:"id"`
	Cmd       string `json:"cmd"`
	StateDir  string `json:"stateDir"`
	Key       string `json:"key"`
	Email     string `json:"email"`
	Password  string `json:"password"`
	Code      string `json:"code"`
	Term      string `json:"term"`
	Limit     int64  `json:"limit"`
	BundleID  string `json:"bundleId"`
	AppID     int64  `json:"appId"`
	VersionID string `json:"versionId"`
	Out       string `json:"out"`
	Platform  string `json:"platform"`
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type reply struct {
	ID    int       `json:"id"`
	OK    bool      `json:"ok,omitempty"`
	Data  any       `json:"data,omitempty"`
	Error *apiError `json:"error,omitempty"`
	Event string    `json:"event,omitempty"`
}

type server struct {
	out    *json.Encoder
	outMu  sync.Mutex
	store  appstore.AppStore
	kc     *sealedKeychain
	jar    *sealedJar
	cancel map[int]context.CancelFunc
	mu     sync.Mutex
}

func (s *server) send(r reply) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	_ = s.out.Encode(r)
}

func fail(code string, err error) *apiError { return &apiError{Code: code, Message: err.Error()} }

// Sentinel errors from ipatool map to stable codes the UI shows guidance for.
func classify(err error) *apiError {
	switch {
	case errors.Is(err, appstore.ErrAuthCodeRequired):
		return fail("AUTH_CODE_REQUIRED", err)
	case errors.Is(err, appstore.ErrPasswordTokenExpired):
		return fail("SESSION_EXPIRED", err)
	case errors.Is(err, appstore.ErrLicenseRequired):
		return fail("LICENSE_REQUIRED", err)
	case errors.Is(err, appstore.ErrAppNotFound):
		return fail("APP_NOT_FOUND", err)
	case errors.Is(err, appstore.ErrSubscriptionRequired):
		return fail("SUBSCRIPTION_REQUIRED", err)
	case errors.Is(err, appstore.ErrTemporarilyUnavailable):
		return fail("TEMPORARILY_UNAVAILABLE", err)
	case errors.Is(err, context.Canceled):
		return fail("CANCELLED", err)
	}
	return fail("STORE_ERROR", err)
}

func (s *server) init(r request) error {
	key, err := hex.DecodeString(r.Key)
	if err != nil {
		return errors.New("session key is not hex")
	}
	sl, err := newSealer(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(r.StateDir, 0o700); err != nil {
		return err
	}
	if s.kc, err = openKeychain(sl, filepath.Join(r.StateDir, "session.enc")); err != nil {
		return fmt.Errorf("session store: %w", err)
	}
	s.jar, err = openJar(sl, filepath.Join(r.StateDir, "cookies.enc"), func() http.CookieJar {
		j, _ := cookiejar.New(nil)
		return j
	})
	if err != nil {
		return fmt.Errorf("cookie store: %w", err)
	}
	os := operatingsystem.New()
	s.store = appstore.NewAppStore(appstore.Args{
		CookieJar:       s.jar,
		OperatingSystem: os,
		Keychain:        s.kc,
		Machine:         machine.New(machine.Args{OS: os}),
	})
	return nil
}

func (s *server) account() (appstore.Account, error) {
	info, err := s.store.AccountInfo()
	if err != nil {
		return appstore.Account{}, err
	}
	return info.Account, nil
}

func platformOf(v string) (appstore.Platform, error) { return appstore.ParsePlatform(v) }

func (s *server) handle(r request) (any, *apiError) {
	if r.Cmd == "init" {
		if err := s.init(r); err != nil {
			return nil, fail("INIT_FAILED", err)
		}
		return map[string]bool{"ready": true}, nil
	}
	if s.store == nil {
		return nil, fail("NOT_INITIALISED", errors.New("send init first"))
	}
	switch r.Cmd {
	case "status":
		acc, err := s.account()
		if err != nil {
			return map[string]any{"signedIn": false}, nil
		}
		return map[string]any{"signedIn": true, "email": acc.Email, "name": acc.Name, "storefront": acc.StoreFront}, nil

	case "login":
		out, err := s.store.Login(appstore.LoginInput{Email: r.Email, Password: r.Password, AuthCode: r.Code})
		if err != nil {
			return nil, classify(err)
		}
		_ = s.jar.Save()
		return map[string]any{"signedIn": true, "email": out.Account.Email, "name": out.Account.Name, "storefront": out.Account.StoreFront}, nil

	case "logout":
		// Terminate: forget the token and password, the cookies, and every sealed file.
		err := errors.Join(s.store.Revoke(), s.kc.wipe(), s.jar.wipe())
		if err != nil {
			return nil, fail("LOGOUT_FAILED", err)
		}
		return map[string]bool{"signedIn": false}, nil

	case "search":
		acc, err := s.account()
		if err != nil {
			return nil, fail("NOT_SIGNED_IN", err)
		}
		p, err := platformOf(r.Platform)
		if err != nil {
			return nil, fail("BAD_PLATFORM", err)
		}
		limit := r.Limit
		if limit <= 0 || limit > 50 {
			limit = 25
		}
		out, err := s.store.Search(appstore.SearchInput{Account: acc, Term: r.Term, Limit: limit, Platform: p})
		if err != nil {
			return nil, classify(err)
		}
		return out.Results, nil

	case "versions":
		acc, err := s.account()
		if err != nil {
			return nil, fail("NOT_SIGNED_IN", err)
		}
		look, err := s.store.Lookup(appstore.LookupInput{Account: acc, BundleID: r.BundleID})
		if err != nil {
			return nil, classify(err)
		}
		out, err := s.store.ListVersions(appstore.ListVersionsInput{Context: context.Background(), Account: acc, App: look.App})
		if err != nil {
			return nil, classify(err)
		}
		return out, nil

	case "download":
		return s.download(r)
	}
	return nil, fail("UNKNOWN_COMMAND", fmt.Errorf("unknown command %q", r.Cmd))
}

// download mirrors ipatool's own sequence: look up, get a free licence when the
// store asks for one, download, then write the sinf into the package. One
// re-login with the stored credentials covers an expired token.
func (s *server) download(r request) (any, *apiError) {
	if r.BundleID == "" || r.Out == "" {
		return nil, fail("BAD_REQUEST", errors.New("bundleId and out are required"))
	}
	acc, err := s.account()
	if err != nil {
		return nil, fail("NOT_SIGNED_IN", err)
	}
	p, err := platformOf(r.Platform)
	if err != nil {
		return nil, fail("BAD_PLATFORM", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.cancel[r.ID] = cancel
	s.mu.Unlock()
	defer func() { cancel(); s.mu.Lock(); delete(s.cancel, r.ID); s.mu.Unlock() }()

	look, err := s.store.Lookup(appstore.LookupInput{Account: acc, BundleID: r.BundleID, Platform: p})
	if err != nil {
		return nil, classify(err)
	}
	app := look.App

	bar := progressbar.NewOptions64(1, progressbar.OptionSetWriter(io.Discard))
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(300 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				st := bar.State()
				s.send(reply{ID: r.ID, Event: "progress", Data: map[string]any{"bytes": st.CurrentBytes, "percent": st.CurrentPercent}})
			}
		}
	}()
	defer close(stop)

	var dl appstore.DownloadOutput
	relogged, purchased := false, false
	for attempt := 0; attempt < 3; attempt++ {
		dl, err = s.store.Download(appstore.DownloadInput{Context: ctx, Account: acc, App: app, OutputPath: r.Out, Progress: bar, ExternalVersionID: r.VersionID, Platform: p})
		switch {
		case err == nil:
		case errors.Is(err, appstore.ErrPasswordTokenExpired) && !relogged:
			relogged = true
			out, lerr := s.store.Login(appstore.LoginInput{Email: acc.Email, Password: acc.Password})
			if lerr != nil {
				return nil, classify(lerr)
			}
			acc = out.Account
			continue
		case errors.Is(err, appstore.ErrLicenseRequired) && !purchased:
			purchased = true
			perr := s.store.Purchase(appstore.PurchaseInput{Account: acc, App: app, Platform: p})
			if perr != nil && !errors.Is(perr, appstore.ErrLicenseAlreadyExists) {
				return nil, classify(perr)
			}
			if info, ierr := s.store.AccountInfo(); ierr == nil {
				acc = info.Account
			}
			continue
		default:
			return nil, classify(err)
		}
		break
	}
	if err != nil {
		return nil, classify(err)
	}
	if err := s.store.ReplicateSinf(appstore.ReplicateSinfInput{Sinfs: dl.Sinfs, PackagePath: dl.DestinationPath}); err != nil {
		return nil, classify(err)
	}
	_ = s.jar.Save()
	return map[string]any{"path": dl.DestinationPath, "bundleId": app.BundleID, "name": app.Name, "version": app.Version, "purchased": purchased}, nil
}

func main() {
	s := &server{out: json.NewEncoder(os.Stdout), cancel: map[int]context.CancelFunc{}}
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	var wg sync.WaitGroup
	for {
		line, err := in.ReadBytes('\n')
		if len(line) > 0 {
			var r request
			if jerr := json.Unmarshal(line, &r); jerr != nil {
				s.send(reply{Error: fail("BAD_JSON", jerr)})
			} else if r.Cmd == "cancel" {
				s.mu.Lock()
				if c := s.cancel[r.ID]; c != nil {
					c()
				}
				s.mu.Unlock()
			} else if r.Cmd == "init" || r.Cmd == "status" {
				data, aerr := s.handle(r)
				s.send(reply{ID: r.ID, OK: aerr == nil, Data: data, Error: aerr})
			} else {
				wg.Add(1)
				go func() {
					defer wg.Done()
					data, aerr := s.handle(r)
					s.send(reply{ID: r.ID, OK: aerr == nil, Data: data, Error: aerr})
				}()
			}
		}
		if err != nil {
			break
		}
	}
	wg.Wait()
}
