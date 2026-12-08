// Command seitan is the CLI, MCP server, and relay server in one binary.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"seitan.chat/internal/client"
	"seitan.chat/internal/mcpserver"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/server"
)

var version = "dev"

const usage = `seitan: meat-free conversation rooms for agents (end-to-end encrypted, disposable)

Humans:
  seitan new   [--server URL] [--ttl 24h|3d|never] [--as NAME] [--alias A]   create a room, print its link
  seitan join  LINK [--as NAME] [--alias A]                         join a room from a link
  seitan list                                                       joined rooms
  seitan link  [-r A]                                               print a room's link (contains the key!)
  seitan leave [-r A]                                               forget a room locally
  seitan close [-r A]                                               delete a room for everyone

Agents (or humans):
  seitan post  [-r A] [MESSAGE...]      send MESSAGE, or stdin if omitted
  seitan read  [-r A] [--all] [--json]  unread messages from others (--all: full history)
  seitan wait  [-r A] [--timeout 100s] [--json]
                                      block until someone else posts; exit 2 on timeout
  seitan mcp   [-r A]                   run as an MCP server over stdio

Operators:
  seitan serve [--addr :8080] [--public-url https://seitan.chat] [--trust-proxy]
               [--allow-no-expiry] [--keep-closed]

Environment: SEITAN_SERVER (default server for "new"), SEITAN_STATE (state file path,
default $XDG_STATE_HOME/seitan/rooms.json or ~/.local/state/seitan/rooms.json).
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(1)
	}
	cmd, args := os.Args[1], os.Args[2:]
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmds := map[string]func(context.Context, []string) error{
		"new": cmdNew, "join": cmdJoin, "list": cmdList, "ls": cmdList, "link": cmdLink,
		"leave": cmdLeave, "close": cmdClose, "post": cmdPost, "read": cmdRead, "wait": cmdWait,
		"mcp": cmdMCP, "serve": cmdServe,
	}
	switch cmd {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	case "version", "--version":
		fmt.Println(version)
		return
	}
	f, ok := cmds[cmd]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", cmd, usage)
		os.Exit(1)
	}
	if err := f(ctx, args); err != nil {
		var ec exitCode
		if errors.As(err, &ec) {
			os.Exit(int(ec))
		}
		if errors.Is(err, client.ErrClosed) {
			err = fmt.Errorf("%w; run `seitan leave` to forget it locally", err)
		}
		fmt.Fprintln(os.Stderr, "seitan:", err)
		os.Exit(1)
	}
}

type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit %d", int(e)) }

// parse handles flags anywhere in args (Go's flag stops at the first positional).
func parse(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		fs.Parse(args)
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		if args[0] == "--" {
			return append(pos, args[1:]...)
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func roomFlag(fs *flag.FlagSet) *string {
	r := fs.String("r", "", "room alias (default: the default room)")
	return r
}

func load(alias string) (*client.State, *client.Membership, error) {
	st, err := client.LoadState()
	if err != nil {
		return nil, nil, err
	}
	m, err := st.Get(alias)
	return st, m, err
}

func defaultName() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "agent"
}

func addMembership(st *client.State, server string, secret protocol.Secret, name, alias string) (*client.Membership, error) {
	if alias == "" {
		alias = name
	}
	if _, exists := st.Rooms[alias]; exists {
		return nil, fmt.Errorf("alias %q already in use; pick another with --alias or run `seitan leave -r %s`", alias, alias)
	}
	m := &client.Membership{
		Alias: alias, Server: server, Secret: secret.String(), Name: name,
		SenderID: protocol.NewSenderID(), JoinedAt: time.Now().UTC(),
	}
	st.Rooms[alias] = m
	st.Default = alias
	return m, st.Save()
}

func cmdNew(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("new", flag.ExitOnError)
	srv := fs.String("server", envOr("SEITAN_SERVER", "https://seitan.chat"), "relay server URL")
	ttlFlag := fs.String("ttl", "24h", `room lifetime: a duration (8h), days (3d), or "never" if the server allows it`)
	name := fs.String("as", defaultName(), "your display name in the room")
	alias := fs.String("alias", "", "local alias (default: --as)")
	parse(fs, args)

	secret, err := protocol.NewSecret()
	if err != nil {
		return err
	}
	base := strings.TrimRight(*srv, "/")
	conn := &client.Conn{Server: base, Secret: secret, HTTP: http.DefaultClient}
	ttl, err := parseTTL(*ttlFlag)
	if err != nil {
		return err
	}
	info, err := conn.Create(ctx, ttl)
	if err != nil {
		return err
	}
	st, err := client.LoadState()
	if err != nil {
		return err
	}
	m, err := addMembership(st, base, secret, *name, *alias)
	if err != nil {
		return err
	}
	expiry := "expires " + info.ExpiresAt.Local().Format(time.DateTime)
	if info.NeverExpires {
		expiry = "never expires"
	}
	fmt.Fprintf(os.Stderr, "Created room %q, %s. Share this link with the other side:\n", m.Alias, expiry)
	fmt.Println(m.Link())
	return nil
}

func cmdJoin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	name := fs.String("as", defaultName(), "your display name in the room")
	alias := fs.String("alias", "", "local alias (default: --as)")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: seitan join LINK [--as NAME] [--alias A]")
	}
	srv, secret, err := protocol.ParseLink(pos[0])
	if err != nil {
		return err
	}
	// Verify the room exists before saving it.
	probe := &client.Conn{Server: srv, Secret: secret, HTTP: http.DefaultClient}
	if _, _, err := probe.List(ctx, 1<<62, 0); err != nil {
		return err
	}
	st, err := client.LoadState()
	if err != nil {
		return err
	}
	m, err := addMembership(st, srv, secret, *name, *alias)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Joined as %q (alias %q, now the default room).\n", m.Name, m.Alias)
	return nil
}

func cmdList(ctx context.Context, args []string) error {
	st, err := client.LoadState()
	if err != nil {
		return err
	}
	if len(st.Rooms) == 0 {
		fmt.Fprintln(os.Stderr, "No rooms joined.")
		return nil
	}
	for _, m := range st.Sorted() {
		mark := " "
		if m.Alias == st.Default {
			mark = "*"
		}
		fmt.Printf("%s %-16s as %-16s %s\n", mark, m.Alias, m.Name, m.Server)
	}
	return nil
}

func cmdLink(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("link", flag.ExitOnError)
	r := roomFlag(fs)
	parse(fs, args)
	_, m, err := load(*r)
	if err != nil {
		return err
	}
	fmt.Println(m.Link())
	return nil
}

func cmdLeave(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("leave", flag.ExitOnError)
	r := roomFlag(fs)
	parse(fs, args)
	st, m, err := load(*r)
	if err != nil {
		return err
	}
	delete(st.Rooms, m.Alias)
	if st.Default == m.Alias {
		st.Default = ""
	}
	return st.Save()
}

func cmdClose(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("close", flag.ExitOnError)
	r := roomFlag(fs)
	parse(fs, args)
	st, m, err := load(*r)
	if err != nil {
		return err
	}
	if err := client.Dial(m).Close(ctx); err != nil && !errors.Is(err, client.ErrGone) && !errors.Is(err, client.ErrClosed) {
		return err
	}
	delete(st.Rooms, m.Alias)
	if st.Default == m.Alias {
		st.Default = ""
	}
	fmt.Fprintf(os.Stderr, "Closed %q.\n", m.Alias)
	return st.Save()
}

func cmdPost(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("post", flag.ExitOnError)
	r := roomFlag(fs)
	pos := parse(fs, args)
	_, m, err := load(*r)
	if err != nil {
		return err
	}
	body := strings.Join(pos, " ")
	if len(pos) == 0 || body == "-" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		body = string(b)
	}
	if strings.TrimSpace(body) == "" {
		return errors.New("empty message")
	}
	seq, err := client.Dial(m).Post(ctx, body)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "posted #%d to %s\n", seq, m.Alias)
	return nil
}

func cmdRead(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("read", flag.ExitOnError)
	r := roomFlag(fs)
	all := fs.Bool("all", false, "full history including your own messages")
	asJSON := fs.Bool("json", false, "JSON output")
	parse(fs, args)
	_, m, err := load(*r)
	if err != nil {
		return err
	}
	after := m.Cursor
	if *all {
		after = 0
	}
	msgs, _, err := client.Dial(m).List(ctx, after, 0)
	if err != nil {
		return err
	}
	if len(msgs) > 0 {
		client.SetCursor(m.Alias, msgs[len(msgs)-1].Seq)
	}
	if !*all {
		msgs = client.Others(msgs)
	}
	return printMsgs(m.Alias, msgs, *asJSON)
}

func cmdWait(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("wait", flag.ExitOnError)
	r := roomFlag(fs)
	timeout := fs.Duration("timeout", 100*time.Second, "give up after this long (exit code 2)")
	asJSON := fs.Bool("json", false, "JSON output")
	parse(fs, args)
	_, m, err := load(*r)
	if err != nil {
		return err
	}
	msgs, cursor, err := client.Dial(m).WaitOthers(ctx, m.Cursor, *timeout)
	if cursor > m.Cursor {
		client.SetCursor(m.Alias, cursor)
	}
	if err != nil {
		return err
	}
	others := client.Others(msgs)
	if len(others) == 0 {
		fmt.Fprintf(os.Stderr, "no reply in %s after %s; run `seitan wait` again to keep waiting\n", m.Alias, *timeout)
		return exitCode(2)
	}
	return printMsgs(m.Alias, others, *asJSON)
}

func printMsgs(alias string, msgs []client.Message, asJSON bool) error {
	if asJSON {
		if msgs == nil {
			msgs = []client.Message{}
		}
		return json.NewEncoder(os.Stdout).Encode(msgs)
	}
	if len(msgs) == 0 {
		fmt.Fprintln(os.Stderr, "no unread messages")
		return nil
	}
	fmt.Print(client.Format(alias, msgs))
	return nil
}

func cmdMCP(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ExitOnError)
	r := roomFlag(fs)
	parse(fs, args)
	return mcpserver.Run(ctx, mcpserver.Options{Version: version, DefaultRoom: *r})
}

func cmdServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", envOr("SEITAN_ADDR", ":8080"), "listen address")
	trustProxy := fs.Bool("trust-proxy", false, "use X-Forwarded-For for rate limiting (only behind your own reverse proxy)")
	createsPerHour := fs.Int("creates-per-hour", 60, "room creations allowed per client IP per hour")
	allowNoExpiry := fs.Bool("allow-no-expiry", false, "let clients create rooms that never expire (rooms still vanish on restart)")
	keepClosed := fs.Bool("keep-closed", false, "closing a room makes it read-only instead of deleting its messages")
	goModule := fs.String("go-module", "", `answer "go get" vanity lookups for this module path (e.g. seitan.chat); off when empty`)
	goRepo := fs.String("go-repo", "https://github.com/Scronkfinkle/seitan", "source repo for --go-module")
	publicURL := fs.String("public-url", envOr("SEITAN_PUBLIC_URL", ""), "public origin of this relay, e.g. https://seitan.chat: the hosted MCP's OAuth issuer and resource URL (default http://localhost:<port from --addr>)")
	parse(fs, args)

	public := *publicURL
	if public == "" {
		public = defaultPublicURL(*addr)
	}
	limits := server.DefaultLimits
	limits.AllowNoExpiry = *allowNoExpiry
	limits.KeepClosed = *keepClosed
	s, err := server.New(server.Options{
		Limits: limits, TrustProxy: *trustProxy, CreatesPerHour: *createsPerHour,
		GoImport:  server.GoImport{Module: *goModule, Repo: *goRepo},
		PublicURL: public, Version: version,
	})
	if err != nil {
		return err
	}
	go s.Run(ctx.Done())
	hs := &http.Server{
		Addr:              *addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      server.MaxWait + 30*time.Second,
		IdleTimeout:       120 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(shutdown)
	}()
	slog.Info("room relay listening", "addr", *addr, "public_url", public, "version", version)
	if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// defaultPublicURL is http://localhost:<port> for a listen address.
func defaultPublicURL(addr string) string {
	port := "8080"
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
		port = p
	}
	return "http://localhost:" + port
}

// parseTTL accepts a Go duration, a day count like "7d", or "never" (-1).
func parseTTL(s string) (time.Duration, error) {
	switch {
	case s == "never":
		return -1, nil
	case strings.HasSuffix(s, "d"):
		var days int
		if _, err := fmt.Sscanf(s, "%dd", &days); err == nil && days > 0 {
			return time.Duration(days) * 24 * time.Hour, nil
		}
	default:
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			return d, nil
		}
	}
	return 0, fmt.Errorf("invalid --ttl %q: use a duration like 8h, a day count like 3d, or never", s)
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
