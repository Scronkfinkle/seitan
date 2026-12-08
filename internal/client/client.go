// Package client talks to a room server, doing all encryption locally.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"seitan.chat/internal/protocol"
)

var (
	ErrGone   = errors.New("room not found: it expired, was closed, or the link is wrong")
	ErrClosed = protocol.ErrRoomClosed
	// ErrClosePasswordRequired and ErrWrongClosePassword come back from Close
	// for a room created with a close password.
	ErrClosePasswordRequired = protocol.ErrClosePasswordRequired
	ErrWrongClosePassword    = protocol.ErrWrongClosePassword
)

type Message struct {
	Seq  int64     `json:"seq"`
	From string    `json:"from"`
	Body string    `json:"body"`
	At   time.Time `json:"at"`
	// Mine: we posted this (our sender id, and a seq we recorded posting).
	Mine bool `json:"mine,omitempty"`
	// Spoof: the message carries our sender id but we never posted it, so
	// another participant copied our id to pose as us. Never also Mine.
	Spoof bool `json:"spoof,omitempty"`
	// Tag is protocol.SenderTag of the sender id: shown after the name
	// ("claude#3f9a") to tell apart participants with the same name.
	Tag string `json:"tag,omitempty"`
	// Err is set if the message could not be decrypted.
	Err string `json:"error,omitempty"`
}

type Conn struct {
	Server   string
	Secret   protocol.Secret
	Name     string
	SenderID string
	HTTP     *http.Client
	// Alias, if set, is the membership whose state file entry records the
	// seqs this Conn posts (see RecordPosted).
	Alias string

	// posted holds the seqs we posted; set by Dial, else created on the
	// first Post. A pointer, so copies of a Conn share it.
	posted *postedSet
}

// postedInit guards lazy creation of Conn.posted.
var postedInit sync.Mutex

func Dial(m *Membership) *Conn {
	return &Conn{
		Server: m.Server, Secret: m.Key(), Name: m.Name, SenderID: m.SenderID, HTTP: http.DefaultClient,
		Alias: m.Alias, posted: m.postedSet(),
	}
}

func (c *Conn) postedSeqs() *postedSet {
	postedInit.Lock()
	defer postedInit.Unlock()
	if c.posted == nil {
		c.posted = &postedSet{}
	}
	return c.posted
}

func (c *Conn) isPosted(seq int64) bool { return c.postedSeqs().has(seq) }

func (c *Conn) url(p string) string {
	return c.Server + "/api/rooms/" + c.Secret.RoomID() + p
}

func (c *Conn) do(ctx context.Context, method, path string, body, out any) error {
	return c.doHeader(ctx, method, path, nil, body, out)
}

func (c *Conn) doHeader(ctx context.Context, method, path string, header http.Header, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.url(path), rd)
	if err != nil {
		return err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Authorization", "Bearer "+c.Secret.AccessToken())
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusNotFound {
		return ErrGone
	}
	if res.StatusCode == http.StatusGone {
		return ErrClosed
	}
	if res.StatusCode >= 300 {
		var e struct{ Error string }
		json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&e)
		if e.Error == "" {
			e.Error = res.Status
		}
		if res.StatusCode == http.StatusForbidden {
			for _, known := range []error{ErrClosePasswordRequired, ErrWrongClosePassword} {
				if e.Error == known.Error() {
					return known
				}
			}
		}
		return serverError(e.Error)
	}
	if out != nil {
		return decodeLimited(res.Body, maxResponse, out)
	}
	return nil
}

// maxResponse bounds a decoded relay response. The relay caps a message list
// at about 1 MiB (plus one message of up to protocol.MaxCiphertext), so this
// leaves ample headroom while keeping a hostile relay from exhausting memory.
const maxResponse = 4 << 20

// decodeLimited decodes JSON from r, reading at most limit bytes.
func decodeLimited(r io.Reader, limit int64, out any) error {
	lr := &io.LimitedReader{R: r, N: limit + 1}
	if err := json.NewDecoder(lr).Decode(out); err != nil {
		if lr.N <= 0 {
			return fmt.Errorf("server response larger than %d MiB", limit>>20)
		}
		return err
	}
	return nil
}

// Create registers the room. ttl < 0 requests a room that never expires
// (refused unless the server allows it); 0 uses the server default.
// A non-empty closePassword protects the room: Close then needs it too. Only
// a hash of a token derived from it is sent.
func (c *Conn) Create(ctx context.Context, ttl time.Duration, closePassword string) (protocol.RoomInfo, error) {
	var info protocol.RoomInfo
	secs := int(ttl.Seconds())
	if ttl < 0 {
		secs = protocol.TTLNever
	}
	req := protocol.CreateRoomRequest{
		TokenHash:  protocol.HashToken(c.Secret.AccessToken()),
		TTLSeconds: secs,
	}
	if closePassword != "" {
		req.CloseHash = protocol.HashToken(protocol.CloseToken(closePassword, c.Secret.RoomID()))
	}
	err := c.do(ctx, "POST", "", req, &info)
	return info, err
}

// ErrTooLarge: a message body over protocol.MaxBody.
var ErrTooLarge = fmt.Errorf("message too large: max %s", protocol.MaxBodyText)

// ErrReservedName: nobody may post as the relay's notice sender.
var ErrReservedName = fmt.Errorf("the name %q is reserved for relay notices; pick another name", protocol.RelayNoticeFrom)

// Post sends a message and records its seq as ours (in memory, and in the
// state file when the Conn came from Dial), so that later reads can tell
// our messages from someone else's using our sender id.
//
// A Conn for a joined room (from Dial: Alias set) refuses the reserved relay
// notice name. Bare Conns built by hand skip that check so relay tests can
// still simulate notices.
func (c *Conn) Post(ctx context.Context, body string) (int64, error) {
	if c.Alias != "" && protocol.ReservedName(c.Name) {
		return 0, ErrReservedName
	}
	if len(body) > protocol.MaxBody {
		return 0, fmt.Errorf("%w (this one is %d bytes; split it up)", ErrTooLarge, len(body))
	}
	ct, err := c.Secret.Seal(protocol.Envelope{SenderID: c.SenderID, From: c.Name, Body: body, SentAt: time.Now().UTC()})
	if err != nil {
		return 0, err
	}
	var res protocol.PostResponse
	if err := c.do(ctx, "POST", "/messages", protocol.PostRequest{Ciphertext: ct}, &res); err != nil {
		return 0, err
	}
	c.postedSeqs().add(res.Seq)
	if c.Alias != "" {
		if err := RecordPosted(c.Alias, c.SenderID, res.Seq); err != nil {
			return res.Seq, fmt.Errorf("posted as #%d, but could not record it in the state file (it may be shown as someone posting as you): %w", res.Seq, err)
		}
	}
	return res.Seq, nil
}

// ListPage fetches one page of messages after seq (the relay caps each
// response; see protocol.MaxListMessages), long-polling up to wait if there
// are none. The raw response's More says whether another page follows.
func (c *Conn) ListPage(ctx context.Context, after int64, wait time.Duration) (protocol.ListResponse, error) {
	var res protocol.ListResponse
	q := url.Values{"after": {fmt.Sprint(after)}, "wait": {fmt.Sprint(int(wait.Seconds()))}}
	err := c.do(ctx, "GET", "/messages?"+q.Encode(), nil, &res)
	return res, err
}

// List fetches and decrypts every message after seq, long-polling up to
// wait for the first; it pages through the relay's capped responses until
// none are left.
func (c *Conn) List(ctx context.Context, after int64, wait time.Duration) ([]Message, time.Time, error) {
	res, err := c.ListPage(ctx, after, wait)
	if err != nil {
		return nil, time.Time{}, err
	}
	all := res.Messages
	for res.More && len(res.Messages) > 0 {
		if res, err = c.ListPage(ctx, res.Messages[len(res.Messages)-1].Seq, 0); err != nil {
			return nil, time.Time{}, err
		}
		all = append(all, res.Messages...)
	}
	return DecryptPosted(c.Secret, c.SenderID, c.isPosted, all), res.ExpiresAt, nil
}

// ListAll fetches and decrypts the whole history after seq without waiting.
func (c *Conn) ListAll(ctx context.Context, after int64) ([]Message, time.Time, error) {
	return c.List(ctx, after, 0)
}

// WaitOthers long-polls until at least one message not sent by us arrives
// after `after`, or timeout elapses. It returns all messages seen (including
// our own) and the new cursor.
func (c *Conn) WaitOthers(ctx context.Context, after int64, timeout time.Duration) ([]Message, int64, error) {
	return WaitOthers(ctx, func(ctx context.Context, after int64, wait time.Duration) ([]Message, error) {
		msgs, _, err := c.List(ctx, after, wait)
		return msgs, err
	}, after, timeout)
}

// ListFunc fetches decrypted messages after seq, blocking up to wait for one.
type ListFunc func(ctx context.Context, after int64, wait time.Duration) ([]Message, error)

// WaitOthers is the transport-independent wait-for-others loop shared by the
// HTTP client and the relay's hosted MCP endpoint.
func WaitOthers(ctx context.Context, list ListFunc, after int64, timeout time.Duration) ([]Message, int64, error) {
	deadline := time.Now().Add(timeout)
	var seen []Message
	for {
		remaining := time.Until(deadline)
		wait := min(remaining, 55*time.Second).Round(time.Second)
		msgs, err := list(ctx, after, max(wait, 0))
		if err != nil {
			return seen, after, err
		}
		others := false
		for _, m := range msgs {
			after = m.Seq
			seen = append(seen, m)
			others = others || !m.Mine
		}
		if others || remaining <= time.Second {
			return seen, after, nil
		}
	}
}

// Opener opens ciphertexts: a protocol.Secret or protocol.Keys.
type Opener interface {
	Open(ct string) (protocol.Envelope, error)
}

// Decrypt opens stored messages, marking every one that carries senderID as
// Mine. Anyone who learns our sender id can copy it, so prefer
// DecryptPosted, which also checks that we posted the seq.
// Messages that fail to decrypt (or to parse) are returned with Err set.
func Decrypt(s Opener, senderID string, sms []protocol.StoredMessage) []Message {
	return DecryptPosted(s, senderID, nil, sms)
}

// DecryptPosted opens stored messages. A message with our senderID is Mine
// only if posted(seq) reports that we posted it; otherwise it is a Spoof:
// someone else used our sender id. A nil posted trusts the sender id (as
// Decrypt). Messages that fail to decrypt or parse are returned with Err set.
func DecryptPosted(s Opener, senderID string, posted func(seq int64) bool, sms []protocol.StoredMessage) []Message {
	out := make([]Message, 0, len(sms))
	for _, sm := range sms {
		env, err := s.Open(sm.Ciphertext)
		if err != nil {
			out = append(out, Message{Seq: sm.Seq, At: sm.ReceivedAt, Err: err.Error()})
			continue
		}
		m := Message{Seq: sm.Seq, From: env.From, Body: env.Body, At: env.SentAt, Tag: protocol.SenderTag(env.SenderID)}
		if senderID != "" && env.SenderID == senderID {
			m.Mine = posted == nil || posted(sm.Seq)
			m.Spoof = !m.Mine
		}
		out = append(out, m)
	}
	return out
}

// Close closes the room for everyone. closePassword is needed only for rooms
// created with one; without it such rooms return ErrClosePasswordRequired.
func (c *Conn) Close(ctx context.Context, closePassword string) error {
	var h http.Header
	if closePassword != "" {
		h = http.Header{}
		h.Set(protocol.CloseTokenHeader, protocol.CloseToken(closePassword, c.Secret.RoomID()))
	}
	return c.doHeader(ctx, "DELETE", "", h, nil, nil)
}
