package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	flags "github.com/schollz/croc/v11/internal/cli"
	"github.com/schollz/croc/v11/src/croc"
)

func TestOldTransferOptionsAndAutomaticQUIC(t *testing.T) {
	a := newApp()
	if a.Name != "crocquic" {
		t.Fatal(a.Name)
	}
	all := map[string]bool{}
	for _, f := range a.Flags {
		for _, n := range f.Names() {
			all[n] = true
		}
	}
	for _, c := range a.Commands {
		if c.Name == "send" {
			for _, f := range c.Flags {
				for _, n := range f.Names() {
					all[n] = true
				}
			}
		}
	}
	for _, n := range []string{"relay", "local", "out", "code", "transport", "transfers", "port", "no-local", "no-multi", "hash", "zip", "git", "exclude", "exclude-file", "throttleUpload", "overwrite", "remember", "yes"} {
		if !all[n] {
			t.Errorf("missing old option --%s", n)
		}
	}
	for _, n := range []string{"quic", "quic-route", "quic-streams", "tls-ca", "tls-cert", "tls-key", "socks5", "connect"} {
		if all[n] {
			t.Errorf("unexpected transport setup option --%s", n)
		}
	}
}

func TestRememberedRelayAndFreshCodeAreSeparate(t *testing.T) {
	t.Setenv("CROC_CONFIG_DIR", t.TempDir())
	for _, k := range []string{"CROC_RELAY", "CROC_RELAY6", "CROC_PASS"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	oldResolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = oldResolver })
	run := func(args ...string) croc.Options {
		a := newApp()
		for _, cmd := range a.Commands {
			if cmd.Name == "send" {
				cmd.Action = func(c *flags.Context) error { _, err := baseOptions(c); return err }
			}
		}
		var got croc.Options
		a.Action = func(c *flags.Context) error { var err error; got, err = baseOptions(c); return err }
		if err := a.RunContext(context.Background(), append([]string{"crocquic"}, args...)); err != nil {
			t.Fatal(err)
		}
		return got
	}
	_ = run("--relay", "127.0.0.1:34567", "--remember", "send", "placeholder")
	o := run()
	if !o.UseQUIC || o.OnlyLocal {
		t.Fatalf("wrong options: %+v", o)
	}
	o = run()
	if o.RelayAddress != "127.0.0.1:34567" || o.SharedSecret != "" {
		t.Fatalf("remembered options: %+v", o)
	}
	p, _ := configPath()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "SharedSecret") || strings.Contains(string(b), "PRIVATE KEY") {
		t.Fatal("settings must not contain transfer keys or generated codes")
	}
}

func TestProductionSourceHasNoStreamSocketOrHTTPBackend(t *testing.T) {
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		s := string(b)
		for _, bad := range []string{`"net/http"`, `"tcp"`, `"tcp4"`, `"tcp6"`, "net.DialTCP(", "net.ListenTCP(", "SOCK_STREAM", "connectproxy", "x/net/proxy", "tailscale.com"} {
			if strings.Contains(s, bad) {
				t.Errorf("stream/HTTP backend remains in %s: %s", p, bad)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRelayOnlyCLIFlagValidation(t *testing.T) {
	t.Setenv("CROC_CONFIG_DIR", t.TempDir())
	for _, k := range []string{"CROC_RELAY", "CROC_RELAY6", "CROC_PASS"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	oldResolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = oldResolver })

	runBase := func(args ...string) (croc.Options, error) {
		a := newApp()
		var got croc.Options
		a.Action = func(c *flags.Context) error {
			var err error
			got, err = baseOptions(c)
			return err
		}
		err := a.RunContext(context.Background(), append([]string{"crocquic"}, args...))
		return got, err
	}

	if _, err := runBase("--relay-only", "--local", "--relay", "127.0.0.1:9009"); err == nil || !strings.Contains(err.Error(), "--relay-only") {
		t.Fatalf("expected --relay-only + --local error, got %v", err)
	}
	if _, err := runBase("--relay-only"); err == nil || !strings.Contains(err.Error(), "--relay") {
		t.Fatalf("expected missing relay error for --relay-only, got %v", err)
	}
	got, err := runBase("--relay-only", "--relay", "127.0.0.1:9009")
	if err != nil {
		t.Fatalf("unexpected error for valid --relay-only: %v", err)
	}
	if !got.RelayOnly || !got.DisableLocal || got.OnlyLocal || got.QUICStun != "" {
		t.Fatalf("unexpected --relay-only options: %+v", got)
	}
}

func TestCongestionControlCLIFlag(t *testing.T) {
	t.Setenv("CROC_CONFIG_DIR", t.TempDir())
	for _, k := range []string{"CROC_RELAY", "CROC_RELAY6", "CROC_PASS", "CROC_CC"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	oldResolver := net.DefaultResolver
	t.Cleanup(func() { net.DefaultResolver = oldResolver })

	runBase := func(args ...string) (croc.Options, error) {
		a := newApp()
		var got croc.Options
		a.Action = func(c *flags.Context) error {
			var err error
			got, err = baseOptions(c)
			return err
		}
		err := a.RunContext(context.Background(), append([]string{"crocquic"}, args...))
		return got, err
	}

	// Default is cubic.
	got, err := runBase()
	if err != nil {
		t.Fatalf("default --cc failed: %v", err)
	}
	if got.CongestionControl != "cubic" {
		t.Fatalf("expected default CongestionControl=cubic, got %q", got.CongestionControl)
	}

	// Explicit --cc bbr.
	got, err = runBase("--cc", "bbr")
	if err != nil {
		t.Fatalf("--cc bbr failed: %v", err)
	}
	if got.CongestionControl != "bbr" {
		t.Fatalf("expected CongestionControl=bbr, got %q", got.CongestionControl)
	}

	// Invalid --cc value rejected cleanly.
	if _, err := runBase("--cc", "bogus"); err == nil || !strings.Contains(err.Error(), "invalid congestion control") {
		t.Fatalf("expected invalid congestion control error, got %v", err)
	}
}
