// Package cli exposes croc's file-transfer commands over QUIC only.
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	flags "github.com/schollz/croc/v11/internal/cli"
	"github.com/schollz/croc/v11/src/benchmetrics"
	"github.com/schollz/croc/v11/src/codephrase"
	"github.com/schollz/croc/v11/src/comm"
	"github.com/schollz/croc/v11/src/croc"
	log "github.com/schollz/croc/v11/src/logger"
	"github.com/schollz/croc/v11/src/models"
	"github.com/schollz/croc/v11/src/quictransport"
	relayproto "github.com/schollz/croc/v11/src/relay"
	"github.com/schollz/croc/v11/src/utils"
)

var Version = "11.6.5-quic.3"

func Run() error { return RunContext(context.Background()) }
func RunContext(ctx context.Context) error {
	err := newApp().RunContext(ctx, os.Args)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}

func newApp() *flags.App {
	a := flags.NewApp()
	a.Name, a.Version = "crocquic", Version
	a.Usage = "securely transfer files over QUIC"
	a.UsageText = `crocquic [GLOBAL OPTIONS] [COMMAND] [COMMAND OPTIONS] [files or code]

  crocquic send file.txt
  crocquic receive-code
  crocquic --local send folder
  crocquic --out received receive-code
  crocquic relay
  crocquic --relay example.org:9009 send file.txt

Without a configured relay, local discovery is automatic.
Internet transfers use your own QUIC relay (--relay or CROC_RELAY).
Keys and receive codes are generated automatically.`
	a.Flags = []flags.Flag{
		&flags.BoolFlag{Name: "debug", Usage: "show debug logs"},
		&flags.BoolFlag{Name: "yes", Usage: "automatically agree to prompts"},
		&flags.BoolFlag{Name: "stdout", Usage: "write received text/file to stdout"},
		&flags.BoolFlag{Name: "no-compress", Usage: "disable compression"},
		&flags.BoolFlag{Name: "p2p-single-encrypt", Usage: "skip redundant app-layer AES-GCM on channel-bound direct P2P QUIC"},
		&flags.BoolFlag{Name: "ask", Usage: "prompt both sender and recipient"},
		&flags.BoolFlag{Name: "local", Usage: "use local connections only"},
		&flags.BoolFlag{Name: "relay-only", Usage: "force QUIC relay only (skip local discovery and direct P2P)"},
		&flags.BoolFlag{Name: "ignore-stdin", Usage: "ignore piped stdin"},
		&flags.BoolFlag{Name: "overwrite", Usage: "do not prompt to overwrite or resume"},
		&flags.BoolFlag{Name: "rename", Usage: "receive existing filenames under a new name"},
		&flags.BoolFlag{Name: "quiet", Usage: "disable output"},
		&flags.BoolFlag{Name: "disable-clipboard", Usage: "disable copying the receive code"},
		&flags.BoolFlag{Name: "extended-clipboard", Usage: "copy the complete receive command"},
		&flags.BoolFlag{Name: "remember", Usage: "remember explicitly supplied transfer settings"},
		&flags.BoolFlag{Name: "no-update-check", Hidden: true, Usage: "compatibility option; no network update checks are performed"},
		&flags.BoolFlag{Name: "classic", Hidden: true, Usage: "compatibility option; positional receive codes are already supported"},
		&flags.BoolFlag{Name: "internal-dns", Usage: "use the built-in UDP DNS resolver"},
		&flags.BoolFlag{Name: "testing", Hidden: true},
		&flags.StringFlag{Name: "relay", Usage: "QUIC relay address HOST:PORT", EnvVars: []string{"CROC_RELAY"}},
		&flags.StringFlag{Name: "relay6", Usage: "IPv6 QUIC relay address", EnvVars: []string{"CROC_RELAY6"}},
		&flags.StringFlag{Name: "pass", Value: models.DEFAULT_PASSPHRASE, Usage: "relay password or password file", EnvVars: []string{"CROC_PASS"}},
		&flags.StringFlag{Name: "out", Value: ".", Usage: "output folder"},
		&flags.StringFlag{Name: "ip", Usage: "sender address if known, e.g. 192.168.1.10:9009"},
		&flags.StringFlag{Name: "iface", Usage: "pin local discovery and direct P2P to a network interface name"},
		&flags.StringFlag{Name: "cc", Value: "cubic", Usage: "QUIC congestion control algorithm: cubic or bbr", EnvVars: []string{"CROC_CC"}},
		&flags.StringFlag{Name: "multicast", Value: "239.255.255.250", Usage: "LAN discovery multicast address"},
		&flags.StringFlag{Name: "curve", Value: "p256", Usage: "PAKE encryption curve"},
		&flags.StringFlag{Name: "throttleUpload", Usage: "upload rate limit, e.g. 500k or 10m"},
	}
	a.Commands = []*flags.Command{
		{Name: "send", Usage: "send files or a folder", ArgsUsage: "[files or folders]", Action: send, Flags: []flags.Flag{
			&flags.StringFlag{Name: "code", Aliases: []string{"c"}, Usage: "custom receive code (otherwise random)"},
			&flags.StringFlag{Name: "transport", Value: "auto", Usage: "file route: auto, relay, direct (derp is a legacy alias for direct QUIC)"},
			&flags.StringFlag{Name: "hash", Value: "xxhash", Usage: "hash: xxhash, imohash, md5, highway"},
			&flags.StringFlag{Name: "text", Aliases: []string{"t"}, Usage: "send text"},
			&flags.BoolFlag{Name: "zip", Usage: "zip folders before sending"},
			&flags.BoolFlag{Name: "git", Usage: "respect .gitignore"},
			&flags.BoolFlag{Name: "no-local", Usage: "disable the embedded local relay"},
			&flags.BoolFlag{Name: "no-multi", Usage: "use one data stream"},
			&flags.IntFlag{Name: "port", Value: 9009, Usage: "local relay UDP port"},
			&flags.IntFlag{Name: "transfers", Value: 4, Usage: "parallel data streams (1-8)"},
			&flags.StringFlag{Name: "exclude", Usage: "comma-separated filename fragments to exclude"},
			&flags.StringFlag{Name: "exclude-file", Usage: "comma-separated exact relative paths to exclude"},
		}},
		{Name: "relay", Usage: "start a QUIC relay; certificate and key are automatic", Action: relay, Flags: []flags.Flag{
			&flags.StringFlag{Name: "host", Value: "0.0.0.0", Usage: "listen address"},
			&flags.IntFlag{Name: "port", Value: 9009, Usage: "UDP port", EnvVars: []string{"CROC_PORT"}},
			&flags.StringFlag{Name: "ports", Usage: "legacy control/data channel list; only the first is a physical UDP port", EnvVars: []string{"CROC_PORTS"}},
			&flags.IntFlag{Name: "transfers", Value: 5, Usage: "control plus data channels (2-9)"},
			&flags.IntFlag{Name: "max-rooms-open", Value: relayproto.DEFAULT_MAX_ROOMS_OPEN},
			&flags.IntFlag{Name: "max-pending-handshakes", Value: relayproto.DEFAULT_MAX_PENDING_HANDSHAKES},
			&flags.IntFlag{Name: "max-pending-handshakes-per-source", Value: relayproto.DEFAULT_MAX_PENDING_HANDSHAKES_PER_SOURCE},
			&flags.DurationFlag{Name: "first-message-timeout", Value: relayproto.DEFAULT_FIRST_MESSAGE_TIMEOUT},
			&flags.DurationFlag{Name: "handshake-timeout", Value: relayproto.DEFAULT_HANDSHAKE_TIMEOUT},
			&flags.IntFlag{Name: "source-join-limit", Value: relayproto.DEFAULT_SOURCE_JOIN_LIMIT},
			&flags.IntFlag{Name: "room-join-limit", Value: relayproto.DEFAULT_ROOM_JOIN_LIMIT},
			&flags.DurationFlag{Name: "join-limit-window", Value: relayproto.DEFAULT_JOIN_LIMIT_WINDOW},
		}},
		{Name: "probe", Usage: "check a configured QUIC relay", Action: func(c *flags.Context) error {
			address := effectiveRelay(c)
			if address == "" {
				return errors.New("specify --relay HOST:PORT")
			}
			d, err := relayproto.MeasureServerLatencyContext(c.Context, address, 5*time.Second)
			if err == nil {
				fmt.Printf("QUIC/UDP relay reachable in %s\n", d)
			}
			return err
		}},
	}
	a.Before = func(c *flags.Context) error {
		setDebugLevel(c)
		net.DefaultResolver = quictransport.UDPResolver()
		models.INTERNAL_DNS = c.Bool("internal-dns")
		cc, err := quictransport.NormalizeCongestionControl(c.String("cc"))
		if err != nil {
			return err
		}
		m, err := quictransport.New(c.Context, quictransport.Config{CongestionControl: cc})
		if err != nil {
			return err
		}
		quictransport.Enable(m)
		comm.SetDialer(m.Dial)
		relayproto.SetListenerFactory(m.Listen)
		log.Debug("network policy active: QUIC file/control streams; UDP-only ICE, discovery and DNS")
		return nil
	}
	a.After = func(c *flags.Context) error {
		if m := quictransport.Current(); m != nil {
			_ = m.Close()
		}
		comm.SetDialer(nil)
		relayproto.SetListenerFactory(nil)
		quictransport.Enable(nil)
		return nil
	}
	a.Action = receive
	return a
}

func setDebugLevel(c *flags.Context) {
	if c.Bool("quiet") {
		log.SetLevel("error")
	} else if c.Bool("debug") {
		log.SetLevel("debug")
	} else {
		log.SetLevel("warn")
	}
}

func configPath() (string, error) {
	dir, err := utils.GetConfigDir(true)
	return filepath.Join(dir, "settings.json"), err
}

// Only explicit preferences are remembered. Generated codes and private keys
// are never stored in preferences, including when --remember is supplied.
var rememberedFlags = []string{"relay", "relay6", "pass", "curve", "multicast", "throttleUpload", "disable-clipboard", "extended-clipboard", "no-compress", "yes"}

func loadSettings(c *flags.Context) error {
	p, err := configPath()
	if err != nil {
		return err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var saved map[string]string
	if err = json.Unmarshal(b, &saved); err != nil {
		return fmt.Errorf("invalid saved settings: %w", err)
	}
	for _, k := range rememberedFlags {
		if v, ok := saved[k]; ok && !c.IsSet(k) {
			// Global flags belong to the top-level context, even in subcommands.
			for _, ctx := range c.Lineage() {
				if err = ctx.Set(k, v); err == nil {
					break
				}
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}
func saveSettings(c *flags.Context) error {
	if !c.Bool("remember") {
		return nil
	}
	p, err := configPath()
	if err != nil {
		return err
	}
	saved := map[string]string{}
	if b, e := os.ReadFile(p); e == nil {
		if err = json.Unmarshal(b, &saved); err != nil {
			return err
		}
	}
	for _, k := range rememberedFlags {
		if c.IsSet(k) {
			switch k {
			case "disable-clipboard", "extended-clipboard", "no-compress", "yes":
				saved[k] = strconv.FormatBool(c.Bool(k))
			default:
				saved[k] = c.String(k)
			}
		}
	}
	b, err := json.MarshalIndent(saved, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return err
	}
	_, err = f.Write(b)
	ce := f.Close()
	if err != nil {
		return err
	}
	return ce
}
func effectiveRelay(c *flags.Context) string {
	if c.String("relay") != "" {
		return c.String("relay")
	}
	return c.String("relay6")
}
func determinePass(c *flags.Context) string {
	p := c.String("pass")
	if b, e := os.ReadFile(p); e == nil {
		p = string(b)
	}
	return strings.TrimSpace(p)
}
func baseOptions(c *flags.Context) (croc.Options, error) {
	if err := loadSettings(c); err != nil {
		return croc.Options{}, err
	}
	cc, err := quictransport.NormalizeCongestionControl(c.String("cc"))
	if err != nil {
		return croc.Options{}, err
	}
	o := croc.Options{UseQUIC: true, QUICStreams: 4, QUICStun: "stun:stun.l.google.com:19302", IsSender: false, Debug: c.Bool("debug"), NoPrompt: c.Bool("yes"), RelayAddress: c.String("relay"), RelayAddress6: c.String("relay6"), RelayPassword: determinePass(c), Stdout: c.Bool("stdout"), Ask: c.Bool("ask"), OnlyLocal: c.Bool("local"), RelayOnly: c.Bool("relay-only"), IgnoreStdin: c.Bool("ignore-stdin"), Overwrite: c.Bool("overwrite"), Rename: c.Bool("rename"), Curve: c.String("curve"), HashAlgorithm: "xxhash", NoCompress: c.Bool("no-compress"), MulticastAddress: c.String("multicast"), Quiet: c.Bool("quiet"), DisableClipboard: c.Bool("disable-clipboard"), ExtendedClipboard: c.Bool("extended-clipboard"), NoUpdateCheck: true, P2PSingleEncrypt: c.Bool("p2p-single-encrypt"), Interface: c.String("iface"), CongestionControl: cc, ThrottleUpload: c.String("throttleUpload"), IP: c.String("ip"), Transport: croc.TransportAuto}
	if o.RelayOnly {
		if o.OnlyLocal {
			return croc.Options{}, errors.New("--relay-only cannot be combined with --local")
		}
		if o.RelayAddress == "" && o.RelayAddress6 == "" {
			return croc.Options{}, errors.New("--relay-only requires a configured --relay or --relay6 (or CROC_RELAY)")
		}
		o.DisableLocal = true
		o.QUICStun = ""
	}
	if o.OnlyLocal {
		o.RelayAddress = ""
		o.RelayAddress6 = ""
	}
	if o.RelayAddress == "" && o.RelayAddress6 == "" {
		o.OnlyLocal = true
	}
	if o.OnlyLocal {
		o.QUICStun = ""
	}
	// Test/container overrides don't add public CLI options or alter routing defaults.
	if ip := os.Getenv("CROC_QUIC_BIND_IP"); ip != "" {
		o.QUICBindIP = ip
	}
	if stun, ok := os.LookupEnv("CROC_QUIC_STUN"); ok {
		o.QUICStun = stun
	}
	if err := saveSettings(c); err != nil {
		return o, err
	}
	return o, nil
}

func send(c *flags.Context) error {
	o, err := baseOptions(c)
	if err != nil {
		return err
	}
	o.IsSender = true
	o.Transport, err = croc.ParseTransportMode(c.String("transport"))
	if err != nil {
		return err
	}
	o.DisableLocal = c.Bool("no-local") || o.RelayOnly
	if o.RelayOnly && o.Transport == croc.TransportDirect {
		return errors.New("--relay-only cannot be combined with --transport direct")
	}
	if o.DisableLocal && o.OnlyLocal {
		return errors.New("--no-local needs a configured --relay")
	}
	o.NoMultiplexing = c.Bool("no-multi")
	o.QUICStreams = c.Int("transfers")
	if o.QUICStreams < 1 || o.QUICStreams > 8 {
		return errors.New("--transfers must be 1-8")
	}
	port := c.Int("port")
	if port < 1 || port+o.QUICStreams > 65535 {
		return errors.New("invalid --port")
	}
	for i := 0; i <= o.QUICStreams; i++ {
		o.RelayPorts = append(o.RelayPorts, strconv.Itoa(port+i))
	}
	o.HashAlgorithm = c.String("hash")
	o.ZipFolder = c.Bool("zip")
	o.GitIgnore = c.Bool("git")
	o.SendingText = c.String("text") != ""
	for _, s := range strings.Split(c.String("exclude"), ",") {
		if s = strings.ToLower(strings.TrimSpace(s)); s != "" {
			o.Exclude = append(o.Exclude, s)
		}
	}
	for _, s := range strings.Split(c.String("exclude-file"), ",") {
		if s = utils.NormalizeRelativePath(strings.TrimSpace(s)); s != "" && s != "." {
			o.ExcludeFile = append(o.ExcludeFile, s)
		}
	}
	o.SharedSecret = c.String("code")
	if s := os.Getenv("CROC_SECRET"); s != "" {
		o.SharedSecret = s
	}
	if o.SharedSecret == "" {
		o.SharedSecret, err = codephrase.Generate()
		if err != nil {
			return err
		}
	}
	names := c.Args().Slice()
	var temporary string
	if o.SendingText {
		f, e := os.CreateTemp("", "croc-stdin-")
		if e != nil {
			return e
		}
		temporary = f.Name()
		defer os.Remove(temporary)
		_, err = f.WriteString(c.String("text"))
		ce := f.Close()
		if err != nil {
			return err
		}
		if ce != nil {
			return ce
		}
		names = []string{temporary}
	} else if len(names) == 0 && !o.IgnoreStdin && os.Stdin != nil {
		st, e := os.Stdin.Stat()
		if e == nil && st.Mode()&os.ModeCharDevice == 0 {
			f, e := os.CreateTemp("", "croc-stdin-")
			if e != nil {
				return e
			}
			temporary = f.Name()
			defer os.Remove(temporary)
			_, err = io.Copy(f, os.Stdin)
			ce := f.Close()
			if err != nil {
				return err
			}
			if ce != nil {
				return ce
			}
			names = []string{temporary}
			o.SendingText = true
		}
	}
	if len(names) == 0 {
		return errors.New("specify files: crocquic send file.txt")
	}
	files, empty, folders, err := croc.GetFilesInfoWithExactExclusionsContext(c.Context, names, o.ZipFolder, o.GitIgnore, o.Exclude, o.ExcludeFile)
	if err != nil {
		return err
	}
	if len(o.Exclude) > 0 {
		keep := func(f croc.FileInfo) bool {
			p := strings.ToLower(filepath.ToSlash(filepath.Join(f.FolderRemote, f.Name)))
			for _, x := range o.Exclude {
				if strings.Contains(p, x) {
					return false
				}
			}
			return true
		}
		filtered := files[:0]
		for _, f := range files {
			if keep(f) {
				filtered = append(filtered, f)
			}
		}
		files = filtered
		dirs := empty[:0]
		for _, f := range empty {
			if keep(f) {
				dirs = append(dirs, f)
			}
		}
		empty = dirs
	}
	client, err := croc.NewCtx(c.Context, o)
	if err != nil {
		return err
	}
	return client.Send(files, empty, folders)
}
func receive(c *flags.Context) error {
	if c.Args().Len() > 0 && (c.Args().First() == "ssh" || c.Args().First() == "store" || c.Args().First() == "serve" || c.Args().First() == "update") {
		return errors.New("this build supports file transfer, LAN, QUIC relay, and direct QUIC only")
	}
	o, err := baseOptions(c)
	if err != nil {
		return err
	}
	o.SharedSecret = strings.Join(c.Args().Slice(), "-")
	if o.SharedSecret == "" {
		o.SharedSecret = os.Getenv("CROC_SECRET")
	}
	if o.SharedSecret == "" {
		o.SharedSecret, err = utils.GetInputContext(c.Context, "Enter receive code: ")
		if err != nil {
			return err
		}
	}
	if err = os.MkdirAll(c.String("out"), 0755); err != nil {
		return err
	}
	if err = os.Chdir(c.String("out")); err != nil {
		return err
	}
	client, err := croc.NewCtx(c.Context, o)
	if err != nil {
		return err
	}
	return client.Receive()
}

func relay(c *flags.Context) error {
	setDebugLevel(c)
	var ports []string
	if c.IsSet("ports") {
		for _, s := range strings.Split(c.String("ports"), ",") {
			if s = strings.TrimSpace(s); s != "" {
				ports = append(ports, s)
			}
		}
	} else {
		n := c.Int("transfers")
		if n < 2 || n > 9 {
			return errors.New("relay --transfers must be 2-9")
		}
		for i := 0; i < n; i++ {
			ports = append(ports, strconv.Itoa(c.Int("port")+i))
		}
	}
	if len(ports) < 2 || len(ports) > 9 {
		return errors.New("relay needs one control channel and 1-8 data channels")
	}
	seen := map[int]bool{}
	for _, s := range ports {
		p, e := strconv.Atoi(s)
		if e != nil || p < 1 || p > 65535 || seen[p] {
			return errors.New("invalid or duplicate relay port/channel")
		}
		seen[p] = true
	}
	for _, k := range []string{"max-rooms-open", "max-pending-handshakes", "max-pending-handshakes-per-source", "source-join-limit", "room-join-limit"} {
		if c.Int(k) <= 0 {
			return fmt.Errorf("--%s must be positive", k)
		}
	}
	for _, k := range []string{"first-message-timeout", "handshake-timeout", "join-limit-window"} {
		if c.Duration(k) <= 0 {
			return fmt.Errorf("--%s must be positive", k)
		}
	}
	m := quictransport.Current()
	if m == nil {
		return errors.New("QUIC transport is not initialized")
	}
	if err := m.Bind(net.JoinHostPort(c.String("host"), ports[0])); err != nil {
		return err
	}
	benchmetrics.ResetRelay(len(ports) - 1)
	defer benchmetrics.FlushRelaySession()
	ccNote := ""
	if m.CongestionControl() == "bbr" {
		ccNote = " cc=bbr"
	}
	fmt.Fprintf(os.Stderr, "crocquic %s relay listening on UDP %s%s (TLS key generated automatically)\n", Version, m.LocalAddr(), ccNote)
	sigCtx, stopSignals := signal.NotifyContext(c.Context, syscall.SIGINT, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()
	capabilities, err := relayproto.NewRelayCapabilitySet(len(ports) - 1)
	if err != nil {
		return err
	}
	level := "warn"
	if c.Bool("debug") {
		level = "debug"
	}
	result := make(chan error, len(ports))
	// Start each logical channel against the single shared QUIC listener.
	for i, p := range ports {
		banner := ""
		if i == 0 {
			banner = strings.Join(ports[1:], ",")
		}
		go func(port, banner string) {
			result <- relayproto.RunWithOptionsAsync(c.String("host"), port, determinePass(c), relayproto.WithCtx(ctx), relayproto.WithLogLevel(level), relayproto.WithBanner(banner), relayproto.WithCongestionControl(m.CongestionControl()), relayproto.WithFastAdmission(capabilities), relayproto.WithMaxRoomsOpen(c.Int("max-rooms-open")), relayproto.WithMaxPendingHandshakes(c.Int("max-pending-handshakes")), relayproto.WithMaxPendingHandshakesPerSource(c.Int("max-pending-handshakes-per-source")), relayproto.WithFirstMessageTimeout(c.Duration("first-message-timeout")), relayproto.WithHandshakeTimeout(c.Duration("handshake-timeout")), relayproto.WithAdmissionLimits(c.Int("source-join-limit"), c.Int("room-join-limit"), c.Duration("join-limit-window")))
		}(p, banner)
	}
	err = <-result
	cancel()
	_ = m.Close()
	for i := 1; i < len(ports); i++ {
		<-result
	}
	if c.Context.Err() != nil {
		return c.Context.Err()
	}
	return err
}
