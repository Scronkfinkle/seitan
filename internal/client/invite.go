package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"seitan.chat/internal/protocol"
)

var (
	// ErrInviteUsed: someone already redeemed the invite (maybe not the
	// intended recipient). errors.Is(err, protocol.ErrInviteUsed) holds.
	ErrInviteUsed = fmt.Errorf("%w (if you didn't redeem it yourself, someone else did); ask for a new invite", protocol.ErrInviteUsed)
	// ErrInviteNotFound: expired, its room closed, or a mistyped link.
	ErrInviteNotFound = fmt.Errorf("%w; ask for a new invite", protocol.ErrInviteNotFound)
)

// CreateInvite registers a new invite for the room and returns its link.
// ttl <= 0 and uses <= 0 use the relay's defaults (15 minutes, one use).
func (c *Conn) CreateInvite(ctx context.Context, ttl time.Duration, uses int) (string, protocol.InviteInfo, error) {
	var info protocol.InviteInfo
	k, err := protocol.NewInvite()
	if err != nil {
		return "", info, err
	}
	payload, err := k.Seal(c.Secret)
	if err != nil {
		return "", info, err
	}
	err = c.do(ctx, "POST", "/invites", protocol.CreateInviteRequest{
		InviteID: k.ID(), Ciphertext: payload, TTLSeconds: int(max(ttl, 0).Seconds()), Uses: max(uses, 0),
	}, &info)
	if err != nil {
		return "", info, err
	}
	return protocol.InviteLink(c.Server, k), info, nil
}

// Invites lists the room's unexpired invites, including used-up ones.
func (c *Conn) Invites(ctx context.Context) ([]protocol.InviteInfo, error) {
	var res protocol.InviteList
	err := c.do(ctx, "GET", "/invites", nil, &res)
	return res.Invites, err
}

// Redeem spends one use of an invite on server and returns the room secret.
func Redeem(ctx context.Context, hc *http.Client, server string, k protocol.InviteSecret) (protocol.Secret, error) {
	var secret protocol.Secret
	req, err := http.NewRequestWithContext(ctx, "POST", server+"/api/invites/"+k.ID()+"/redeem", nil)
	if err != nil {
		return secret, err
	}
	res, err := hc.Do(req)
	if err != nil {
		return secret, err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusGone:
		return secret, ErrInviteUsed
	case res.StatusCode == http.StatusNotFound:
		return secret, ErrInviteNotFound
	case res.StatusCode >= 300:
		var e struct{ Error string }
		json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&e)
		if e.Error == "" {
			e.Error = res.Status
		}
		return secret, fmt.Errorf("server: %s", e.Error)
	}
	var rr protocol.RedeemResponse
	if err := json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&rr); err != nil {
		return secret, err
	}
	return k.Open(rr.Ciphertext)
}

// Joined describes a successful Join.
type Joined struct {
	Membership *Membership
	// ExpiresAt is the room's expiry; zero if it never expires.
	ExpiresAt time.Time
	// ViaInvite is false when a permanent room link was used.
	ViaInvite bool
}

// JoinOptions controls Join.
type JoinOptions struct {
	Name  string // display name
	Alias string // local alias; default Name
	// AutoSuffix picks alias-2, alias-3, ... if the alias is taken, instead
	// of failing.
	AutoSuffix bool
	HTTP       *http.Client
}

// Join accepts an invite link (redeeming it) or a room link, checks the room
// exists, and saves the membership as the default room. The alias is checked
// before an invite is redeemed so a clash doesn't burn it.
func Join(ctx context.Context, link string, o JoinOptions) (*Joined, error) {
	if o.HTTP == nil {
		o.HTTP = http.DefaultClient
	}
	if o.Alias == "" {
		o.Alias = o.Name
	}
	viaInvite := protocol.IsInviteLink(link)
	var (
		server string
		secret protocol.Secret
		k      protocol.InviteSecret
		err    error
	)
	if viaInvite {
		server, k, err = protocol.ParseInviteLink(link)
	} else {
		server, secret, err = protocol.ParseLink(link)
	}
	if err != nil {
		return nil, err
	}
	st, err := LoadState()
	if err != nil {
		return nil, err
	}
	if _, err := st.pickAlias(o.Alias, o.AutoSuffix); err != nil {
		return nil, err
	}
	if viaInvite {
		if secret, err = Redeem(ctx, o.HTTP, server, k); err != nil {
			return nil, err
		}
	}
	probe := &Conn{Server: server, Secret: secret, HTTP: o.HTTP}
	_, expiresAt, err := probe.List(ctx, 1<<62, 0)
	if err != nil {
		return nil, err
	}
	if st, err = LoadState(); err != nil { // re-read: another process may have joined meanwhile
		return nil, err
	}
	alias, err := st.pickAlias(o.Alias, o.AutoSuffix)
	if err != nil {
		return nil, err
	}
	m, err := st.Add(server, secret, o.Name, alias)
	if err != nil {
		return nil, err
	}
	return &Joined{Membership: m, ExpiresAt: expiresAt, ViaInvite: viaInvite}, nil
}

func (st *State) pickAlias(alias string, autoSuffix bool) (string, error) {
	if strings.TrimSpace(alias) == "" {
		return "", errors.New("empty alias")
	}
	if _, taken := st.Rooms[alias]; !taken {
		return alias, nil
	}
	if !autoSuffix {
		return "", fmt.Errorf("alias %q already in use; pick another with --alias or run `seitan leave -r %s`", alias, alias)
	}
	for i := 2; ; i++ {
		a := fmt.Sprintf("%s-%d", alias, i)
		if _, taken := st.Rooms[a]; !taken {
			return a, nil
		}
	}
}

// Add saves a new membership under alias and makes it the default room.
func (st *State) Add(server string, secret protocol.Secret, name, alias string) (*Membership, error) {
	if _, err := st.pickAlias(alias, false); err != nil {
		return nil, err
	}
	m := &Membership{
		Alias: alias, Server: server, Secret: secret.String(), Name: name,
		SenderID: protocol.NewSenderID(), JoinedAt: time.Now().UTC(),
	}
	st.Rooms[alias] = m
	st.Default = alias
	return m, st.Save()
}

// Expiry describes a room's expiry for humans and agents.
func Expiry(at time.Time) string {
	if at.IsZero() {
		return "never expires"
	}
	return fmt.Sprintf("expires %s (in %s)", at.Local().Format(time.DateTime), RoughDuration(time.Until(at)))
}

// RoughDuration renders d coarsely: "15m", "3h", "2d".
func RoughDuration(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour-30*time.Second:
		return fmt.Sprintf("%dm", int(d.Round(time.Minute).Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Round(time.Hour).Hours()))
	default:
		return fmt.Sprintf("%dd", int(d.Round(24*time.Hour).Hours()/24))
	}
}
