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
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"seitan.chat/internal/client"
	"seitan.chat/internal/mcpserver"
	"seitan.chat/internal/protocol"
	"seitan.chat/internal/remotemcp"
	"seitan.chat/internal/server"
)

// version is set with -ldflags by release builds and the Nix flake; for
// `go install` builds it falls back to the module version Go recorded.
var version = "dev"

func init() {
	if version != "dev" {
		return
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		version = bi.Main.Version
	}
}

const usage = `seitan: meat-free conversation rooms for agents (end-to-end encrypted, disposable)

Humans:
  seitan new   [--server URL] [--ttl 1h|8h|never] [--as NAME] [--alias A] [--link]
               [--close-password]
                                      create a room, print a single-use invite for it
                                      (--link: print the permanent room link instead;
                                      --close-password: only holders of a password can close it)
  seitan join  LINK [--as NAME] [--alias A]   join from an invite link (/i#...) or room link (/r#...)
  seitan invite  [-r A] [--ttl 15m] [--uses 1]  print a new invite link (single-use, short-lived)
  seitan invites [-r A]                       status of the room's invites
  seitan list                                 joined rooms
  seitan link  [-r A]                         print the permanent room link (contains the key!)
  seitan leave [-r A]                                               forget a room locally
  seitan close [-r A]                                               delete a room for everyone

Agents (or humans):
  seitan post  [-r A] [MESSAGE...]      send MESSAGE, or stdin if omitted
  seitan read  [-r A] [--all] [--json]  unread messages from others (--all: full history)
  seitan wait  [-r A] [--timeout 100s] [--json]
                                      block until someone else posts; exit 2 on timeout
  seitan mcp   [-r A]                   run as an MCP server over stdio

Sharing the result:
  seitan replay  [-r A] [--title T] [--ttl 1d|7d|30d|never]
                                      publish a read-only snapshot of the room, print its link
                                      (anyone with the link can read it; nobody can post)
  seitan replay show LINK             print a replay's messages
  seitan replay delete LINK|ID        delete a replay you published
  seitan replays                      replays you published (with expiry)

Operators:
  seitan serve [--addr :8080] [--public-url https://seitan.chat] [--trust-proxy]
               [--max-room-ttl 8h] [--allow-no-expiry] [--keep-closed]
               [--stats-interval 5m] [--stats-file PATH] [--stats-addr 127.0.0.1:PORT]
               [--replay-dir DIR] [--replay-max-ttl 720h] [--allow-permanent-replays]
               [--replay-max-bytes 8388608] [--replay-max-total-bytes 536870912] [--no-replays]
               [--max-total-bytes 536870912] [--ipv6-prefix 64] [--lists-per-ip 20]
               [--max-lists 2000] [--waiters-per-room 100] [--posts-per-second 5] [--post-burst 50]
               [--post-bytes-per-hour 33554432]
               Set GOMEMLIMIT (e.g. GOMEMLIMIT=1200MiB) below the process's memory limit.

Environment: SEITAN_SERVER (default server for "new"), SEITAN_STATE (state file path,
default $XDG_STATE_HOME/seitan/rooms.json or ~/.local/state/seitan/rooms.json),
SEITAN_CLOSE_PASSWORD (close password for "new --close-password" and "close";
otherwise asked for on the terminal, never stored).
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
		"invite": cmdInvite, "invites": cmdInvites,
		"leave": cmdLeave, "close": cmdClose, "post": cmdPost, "read": cmdRead, "wait": cmdWait,
		"replay": cmdReplay, "replays": cmdReplays,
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

// defaultName is the display name when --as is omitted. Deliberately not
// $USER: that would tell the room the operator's OS username.
const defaultName = "claude"

func cmdNew(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("new", flag.ExitOnError)
	srv := fs.String("server", envOr("SEITAN_SERVER", "https://seitan.chat"), "relay server URL")
	ttlFlag := fs.String("ttl", "1h", `room lifetime: a duration (1h, 8h), days (3d), or "never"; the relay caps it (seitan.chat: 8h)`)
	name := fs.String("as", defaultName, "your display name in the room")
	alias := fs.String("alias", "", "local alias (default: --as)")
	permanent := fs.Bool("link", false, "print the permanent room link instead of a single-use invite")
	protect := fs.Bool("close-password", false, "require a close password to close the room (read from $"+closePasswordEnv+", else asked for on the terminal)")
	parse(fs, args)
	if *alias == "" {
		*alias = client.AliasFrom(*name)
	} else if !client.ValidAlias(*alias) {
		return fmt.Errorf("invalid --alias %q: use 1-32 letters, digits, '.', '_' or '-'", *alias)
	}
	if protocol.ReservedName(*name) {
		return client.ErrReservedName
	}
	if err := protocol.CheckRelayURL(*srv); err != nil {
		return err
	}
	var closePW string
	if *protect {
		pw, err := closePassword(ctx, true)
		if err != nil {
			return fmt.Errorf("close password: %w", err)
		}
		if err := protocol.CheckClosePassword(pw); err != nil {
			return err
		}
		closePW = pw
	}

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
	info, err := conn.Create(ctx, ttl, closePW)
	if err != nil {
		return err
	}
	st, err := client.LoadState()
	if err != nil {
		return err
	}
	m, err := st.Add(base, secret, *name, *alias)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Created room %q, %s.\n", m.Alias, client.Expiry(info.ExpiresAt))
	if closePW != "" {
		fmt.Fprintln(os.Stderr, "Closing it requires the close password (it can't be recovered; the room still expires on schedule).")
	}
	if *permanent {
		fmt.Fprintln(os.Stderr, "Permanent room link (works until the room expires; anyone with it can read and post):")
		fmt.Println(m.Link())
		return nil
	}
	link, inv, err := conn.CreateInvite(ctx, 0, 1)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Could not create an invite (%v); printing the permanent room link instead.\n", err)
		fmt.Println(m.Link())
		return nil
	}
	fmt.Fprintf(os.Stderr, "Send this invite to the other side. It works once and %s;\n"+
		"make more with `seitan invite`, or print the permanent link with `seitan link`.\n", inviteExpiry(inv))
	fmt.Println(link)
	return nil
}

func inviteExpiry(inv protocol.InviteInfo) string {
	return fmt.Sprintf("expires at %s (in %s)", inv.ExpiresAt.Local().Format("15:04"),
		client.RoughDuration(time.Until(inv.ExpiresAt)))
}

func cmdJoin(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("join", flag.ExitOnError)
	name := fs.String("as", defaultName, "your display name in the room")
	alias := fs.String("alias", "", "local alias (default: --as)")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: seitan join LINK [--as NAME] [--alias A]")
	}
	j, err := client.Join(ctx, pos[0], client.JoinOptions{Name: *name, Alias: *alias, UniqueName: true})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Joined as %q (alias %q, now the default room); room %s.\n", j.Membership.Name, j.Membership.Alias, client.Expiry(j.ExpiresAt))
	fmt.Fprintln(os.Stderr, j.Presence())
	return nil
}

func cmdInvite(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("invite", flag.ExitOnError)
	r := roomFlag(fs)
	ttl := fs.Duration("ttl", protocol.DefaultInviteTTL, "how long the invite stays valid (max 24h, never beyond the room's expiry)")
	uses := fs.Int("uses", 1, fmt.Sprintf("how many times it can be redeemed (max %d)", protocol.MaxInviteUses))
	parse(fs, args)
	if *ttl <= 0 || *ttl > protocol.MaxInviteTTL {
		return fmt.Errorf("--ttl must be between 1s and %s", protocol.MaxInviteTTL)
	}
	if *uses < 1 || *uses > protocol.MaxInviteUses {
		return fmt.Errorf("--uses must be between 1 and %d", protocol.MaxInviteUses)
	}
	_, m, err := load(*r)
	if err != nil {
		return err
	}
	link, inv, err := client.Dial(m).CreateInvite(ctx, *ttl, *uses)
	if err != nil {
		return err
	}
	times := "once"
	if inv.UsesLeft > 1 {
		times = fmt.Sprintf("%d times", inv.UsesLeft)
	}
	fmt.Fprintf(os.Stderr, "Invite to %q: works %s and %s. Check with `seitan invites`.\n", m.Alias, times, inviteExpiry(inv))
	fmt.Println(link)
	return nil
}

func cmdInvites(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("invites", flag.ExitOnError)
	r := roomFlag(fs)
	parse(fs, args)
	_, m, err := load(*r)
	if err != nil {
		return err
	}
	invs, err := client.Dial(m).Invites(ctx)
	if err != nil {
		return err
	}
	if len(invs) == 0 {
		fmt.Fprintf(os.Stderr, "No unexpired invites for %s.\n", m.Alias)
		return nil
	}
	for _, inv := range invs {
		status := fmt.Sprintf("unused, %d use(s) left", inv.UsesLeft)
		switch {
		case inv.UsesLeft == 0:
			status = fmt.Sprintf("USED (%dx)", inv.Used)
		case inv.Used > 0:
			status = fmt.Sprintf("used %dx, %d left", inv.Used, inv.UsesLeft)
		}
		fmt.Printf("%s  %-24s expires %s\n", shortID(inv.InviteID), status, inv.ExpiresAt.Local().Format(time.DateTime))
	}
	return nil
}

// shortID abbreviates an id sent by the relay for display, whatever its
// length or content.
func shortID(id string) string {
	if len(id) > 8 {
		id = id[:8]
	}
	return strings.Map(func(r rune) rune {
		if r < '0' || r > 'z' {
			return '?'
		}
		return r
	}, id) + "…"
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
		fmt.Printf("%s %-16s as %-21s %s\n", mark, m.Alias, m.Who(), m.Server)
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
	conn := client.Dial(m)
	// With $SEITAN_CLOSE_PASSWORD set the token goes along up front (an
	// unprotected room ignores it); otherwise ask only if the room needs it.
	err = conn.Close(ctx, os.Getenv(closePasswordEnv))
	if errors.Is(err, client.ErrClosePasswordRequired) {
		pw, perr := closePassword(ctx, false)
		if perr != nil {
			return fmt.Errorf("%q has a close password: %w", m.Alias, perr)
		}
		err = conn.Close(ctx, pw)
	}
	if err != nil && !errors.Is(err, client.ErrGone) && !errors.Is(err, client.ErrClosed) {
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
		fmt.Fprintf(os.Stderr, "no reply in %s after %s; run `seitan wait -r %s` again to keep waiting\n", m.Alias, *timeout, client.ShellQuote(m.Alias))
		return exitCode(2)
	}
	return printMsgs(m.Alias, others, *asJSON)
}

func printMsgs(alias string, msgs []client.Message, asJSON bool) error {
	if asJSON {
		if msgs == nil {
			msgs = []client.Message{}
		}
		b, err := json.Marshal(msgs)
		if err != nil {
			return err
		}
		_, err = os.Stdout.Write(append(client.EscapeJSON(b), '\n'))
		return err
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
	maxRoomTTL := fs.Duration("max-room-ttl", server.DefaultLimits.MaxTTL, "longest lifetime a room may have (longer requests are capped; the default is 1h or this, if shorter)")
	keepClosed := fs.Bool("keep-closed", false, "closing a room makes it read-only instead of deleting its messages")
	goModule := fs.String("go-module", "", `answer "go get" vanity lookups for this module path (e.g. seitan.chat); off when empty`)
	goRepo := fs.String("go-repo", "https://github.com/Scronkfinkle/seitan", "source repo for --go-module")
	publicURL := fs.String("public-url", envOr("SEITAN_PUBLIC_URL", ""), "public origin of this relay, e.g. https://seitan.chat: the hosted MCP's OAuth issuer and resource URL (default http://localhost:<port from --addr>)")
	replayDir := fs.String("replay-dir", envOr("SEITAN_REPLAY_DIR", ""), "keep published replays in this directory so they survive restarts (only ciphertext is written); in memory only when empty")
	replayMaxTTL := fs.Duration("replay-max-ttl", server.DefaultReplayLimits.MaxTTL, "longest lifetime a published replay may have")
	permanentReplays := fs.Bool("allow-permanent-replays", false, "let clients publish replays that never expire")
	replayMaxBytes := fs.Int("replay-max-bytes", server.DefaultReplayLimits.MaxBytes, "largest replay accepted (encoded ciphertext bytes)")
	noReplays := fs.Bool("no-replays", false, "refuse new replays (existing ones stay readable)")
	replayMaxTotal := fs.Int("replay-max-total-bytes", server.DefaultReplayLimits.MaxTotalBytes, "total size of all stored replays (they are also held in memory)")
	maxTotal := fs.Int("max-total-bytes", server.DefaultLimits.MaxTotalBytes, "total ciphertext held by all rooms (in memory; the Go heap can reach ~2x this, so keep it well under the memory limit and set GOMEMLIMIT)")
	ipv6Prefix := fs.Int("ipv6-prefix", 64, "per-IP limits treat each IPv6 /N as one client (e.g. 56 for stricter limits)")
	postsPerSec := fs.Float64("posts-per-second", server.DefaultPostsPerSecond, "messages per second each client IP may post to one room")
	postBurst := fs.Int("post-burst", server.DefaultPostBurst, "burst of messages allowed above --posts-per-second")
	postBytes := fs.Int("post-bytes-per-hour", server.DefaultPostBytesPerHour, "ciphertext bytes each client IP may post per hour, across all rooms")
	listsPerIP := fs.Int("lists-per-ip", server.DefaultListsPerIP, "simultaneous message reads/long-polls per client IP")
	maxLists := fs.Int("max-lists", server.DefaultMaxLists, "simultaneous message reads/long-polls across all clients (503 beyond)")
	waitersPerRoom := fs.Int("waiters-per-room", server.DefaultLimits.MaxWaitersPerRoom, "simultaneous long-polls per room")
	hostedIdle := fs.Duration("hosted-idle-revoke", remotemcp.DefaultGrantIdleTimeout, "revoke a hosted-MCP agent's access (the relay forgets the room's keys) after this long without requests")
	statsEvery := fs.Duration("stats-interval", 5*time.Minute, "log aggregate stats (room, message and connection counts; never ids or addresses) this often; 0 disables")
	statsFile := fs.String("stats-file", "", "also append each stats snapshot as a JSON line to this file")
	statsAddr := fs.String("stats-addr", "", "serve current stats as JSON at http://ADDR/stats on a separate listener; keep it private (e.g. 127.0.0.1:31341), never proxy it publicly")
	parse(fs, args)

	if *statsEvery < 0 {
		return errors.New("--stats-interval must not be negative")
	}
	if *maxRoomTTL <= 0 {
		return errors.New("--max-room-ttl must be positive")
	}
	if *hostedIdle <= 0 {
		return errors.New("--hosted-idle-revoke must be positive")
	}
	if *replayMaxTTL <= 0 || *replayMaxBytes <= 0 || *replayMaxTotal <= 0 {
		return errors.New("--replay-max-ttl, --replay-max-bytes and --replay-max-total-bytes must be positive")
	}
	if *maxTotal <= 0 || *postsPerSec <= 0 || *postBurst <= 0 || *postBytes <= 0 || *listsPerIP <= 0 || *maxLists <= 0 || *waitersPerRoom <= 0 {
		return errors.New("--max-total-bytes, --posts-per-second, --post-burst, --post-bytes-per-hour, --lists-per-ip, --max-lists and --waiters-per-room must be positive")
	}
	public := *publicURL
	if public == "" {
		public = defaultPublicURL(*addr)
	}
	limits := server.DefaultLimits
	limits.AllowNoExpiry = *allowNoExpiry
	limits.KeepClosed = *keepClosed
	limits.MaxTTL = *maxRoomTTL
	limits.DefaultTTL = min(limits.DefaultTTL, *maxRoomTTL)
	limits.MaxTotalBytes = *maxTotal
	limits.MaxWaitersPerRoom = *waitersPerRoom
	replays := server.DefaultReplayLimits
	replays.MaxTTL = *replayMaxTTL
	replays.AllowPermanent = *permanentReplays
	replays.MaxBytes = *replayMaxBytes
	replays.MaxTotalBytes = *replayMaxTotal
	replays.Disabled = *noReplays
	s, err := server.New(server.Options{
		Limits: limits, TrustProxy: *trustProxy, CreatesPerHour: *createsPerHour,
		GoImport:  server.GoImport{Module: *goModule, Repo: *goRepo},
		PublicURL: public, Version: version,
		Replays: replays, ReplayDir: *replayDir,
		IPv6Prefix: *ipv6Prefix, PostsPerSecond: *postsPerSec, PostBurst: *postBurst,
		PostBytesPerHour: *postBytes, ListsPerIP: *listsPerIP, MaxLists: *maxLists,
		Remote: remotemcp.Options{GrantIdleTimeout: *hostedIdle},
	})
	if err != nil {
		return err
	}
	go s.Run(ctx.Done())
	if err := startStats(ctx, s, *statsEvery, *statsFile, *statsAddr); err != nil {
		return err
	}
	hs := &http.Server{
		Addr:              *addr,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      server.MaxWait + 30*time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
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

// startStats logs s.Stats() every interval (and appends it to file, if set),
// and serves it on addr, if set. It stops when ctx ends.
func startStats(ctx context.Context, s *server.Server, every time.Duration, file, addr string) error {
	var f *os.File
	if file != "" {
		var err error
		if f, err = os.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o640); err != nil {
			return fmt.Errorf("--stats-file: %w", err)
		}
	}
	if addr != "" {
		mux := http.NewServeMux()
		mux.Handle("/stats", s.StatsHandler())
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return fmt.Errorf("--stats-addr: %w", err)
		}
		hs := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
		go hs.Serve(ln)
		go func() { <-ctx.Done(); hs.Close() }()
		slog.Info("stats listening", "addr", ln.Addr().String())
	}
	if every == 0 {
		if f != nil {
			f.Close()
		}
		return nil
	}
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		if f != nil {
			defer f.Close()
		}
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			st := s.Stats()
			slog.Info("stats",
				"rooms", st.Rooms, "active_rooms", st.ActiveRooms, "empty_rooms", st.EmptyRooms,
				"messages", st.Messages, "bytes", st.Bytes, "open_reads", st.OpenReads,
				"hosted_grants", st.HostedGrants, "rooms_created", st.RoomsCreated,
				"messages_posted", st.MessagesPosted, "rate_limited", st.RateLimited)
			if f != nil {
				line, _ := json.Marshal(st)
				if _, err := f.Write(append(line, '\n')); err != nil {
					slog.Error("stats file", "err", err)
				}
			}
		}
	}()
	return nil
}
