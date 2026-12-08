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

// ReplayRecord is a replay this client published, kept in the state file so
// it can be listed and deleted later. Link contains the replay key.
type ReplayRecord struct {
	ID           string    `json:"id"`
	Link         string    `json:"link"`
	DeleteToken  string    `json:"delete_token"`
	Server       string    `json:"server"`
	Room         string    `json:"room"` // alias it was published from
	Title        string    `json:"title,omitempty"`
	Messages     int       `json:"messages"`
	PublishedAt  time.Time `json:"published_at"`
	ExpiresAt    time.Time `json:"expires_at"` // zero if NeverExpires
	NeverExpires bool      `json:"never_expires,omitempty"`
}

// ErrEmptyRoom is returned when publishing a replay of a room with no
// readable messages.
var ErrEmptyRoom = errors.New("nothing to publish: the room has no messages yet")

// Snapshot fetches and decrypts the whole room history as a replay snapshot.
// Undecryptable messages are left out.
func (c *Conn) Snapshot(ctx context.Context, title string) (protocol.Snapshot, error) {
	msgs, _, err := c.List(ctx, 0, 0)
	if err != nil {
		return protocol.Snapshot{}, err
	}
	snap := protocol.Snapshot{V: protocol.ReplayVersion, PublishedAt: time.Now().UTC().Truncate(time.Second), Messages: []protocol.SnapshotMessage{}}
	if t := strings.TrimSpace(title); t != "" {
		snap.Title = &t
	}
	for _, m := range msgs {
		if m.Err != "" {
			continue
		}
		snap.Messages = append(snap.Messages, protocol.SnapshotMessage{
			Seq: m.Seq, From: m.From, Body: m.Body, At: m.At.UTC(), Notice: m.From == protocol.RelayNoticeFrom, Tag: m.Tag,
		})
	}
	if len(snap.Messages) == 0 {
		return snap, ErrEmptyRoom
	}
	return snap, nil
}

// PublishReplay snapshots the room and publishes it as a read-only replay.
// ttl: 0 for the relay default, negative for never (if the relay allows it).
// The returned record holds the link and delete token; save it with
// State.AddReplay.
func (c *Conn) PublishReplay(ctx context.Context, title string, ttl time.Duration) (*ReplayRecord, error) {
	snap, err := c.Snapshot(ctx, title)
	if err != nil {
		return nil, err
	}
	k, err := protocol.NewReplayKey()
	if err != nil {
		return nil, err
	}
	ct, err := k.Seal(snap)
	if err != nil {
		return nil, err
	}
	secs := int(ttl / time.Second)
	if ttl < 0 {
		secs = protocol.TTLNever
	}
	tok := protocol.NewDeleteToken()
	var info protocol.ReplayInfo
	err = c.do(ctx, "POST", "/replays", protocol.CreateReplayRequest{
		ReplayID: k.ID(), Ciphertext: ct, TTLSeconds: secs, DeleteHash: protocol.HashToken(tok),
	}, &info)
	if err != nil {
		return nil, err
	}
	rec := &ReplayRecord{
		ID: k.ID(), Link: protocol.ReplayLink(c.Server, k), DeleteToken: tok, Server: c.Server,
		Messages: len(snap.Messages), PublishedAt: snap.PublishedAt, ExpiresAt: info.ExpiresAt, NeverExpires: info.NeverExpires,
	}
	if snap.Title != nil {
		rec.Title = *snap.Title
	}
	return rec, nil
}

// FetchReplay downloads and decrypts the replay behind a /t#<key> link.
func FetchReplay(ctx context.Context, hc *http.Client, link string) (protocol.Snapshot, protocol.ReplayResponse, error) {
	var resp protocol.ReplayResponse
	server, k, err := protocol.ParseReplayLink(link)
	if err != nil {
		return protocol.Snapshot{}, resp, err
	}
	if err := request(ctx, hc, "GET", server+"/api/replays/"+k.ID(), nil, &resp); err != nil {
		return protocol.Snapshot{}, resp, err
	}
	snap, err := k.Open(resp.Ciphertext)
	return snap, resp, err
}

// DeleteReplay deletes a published replay with its delete token.
func DeleteReplay(ctx context.Context, hc *http.Client, server, id, deleteToken string) error {
	h := http.Header{}
	h.Set(protocol.DeleteTokenHeader, deleteToken)
	return request(ctx, hc, "DELETE", strings.TrimRight(server, "/")+"/api/replays/"+id, h, nil)
}

// request is a small JSON helper for the unauthenticated replay endpoints.
// 404 maps to protocol.ErrReplayNotFound, 403 to ErrWrongDeleteToken.
func request(ctx context.Context, hc *http.Client, method, url string, h http.Header, out any) error {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return err
	}
	for k, v := range h {
		req.Header[k] = v
	}
	res, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound:
		return protocol.ErrReplayNotFound
	case res.StatusCode == http.StatusForbidden:
		return protocol.ErrWrongDeleteToken
	case res.StatusCode >= 300:
		var e struct{ Error string }
		json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&e)
		if e.Error == "" {
			e.Error = res.Status
		}
		return fmt.Errorf("server: %s", e.Error)
	}
	if out != nil {
		return json.NewDecoder(io.LimitReader(res.Body, 64<<20)).Decode(out)
	}
	return nil
}

// AddReplay records a published replay and saves the state.
func (st *State) AddReplay(r *ReplayRecord) error {
	st.Replays = append(st.Replays, r)
	return st.Save()
}

// FindReplay looks up a recorded replay by link or id.
func (st *State) FindReplay(linkOrID string) (*ReplayRecord, error) {
	s := strings.TrimSpace(linkOrID)
	id := s
	if strings.Contains(s, "#") {
		_, k, err := protocol.ParseReplayLink(s)
		if err != nil {
			return nil, err
		}
		id = k.ID()
	}
	for _, r := range st.Replays {
		if r.ID == id || (len(id) >= 6 && strings.HasPrefix(r.ID, id)) {
			return r, nil
		}
	}
	return nil, fmt.Errorf("no replay %q published from here (see `seitan replays`)", linkOrID)
}

// ForgetReplay drops a replay from the state and saves it.
func (st *State) ForgetReplay(id string) error {
	out := st.Replays[:0]
	for _, r := range st.Replays {
		if r.ID != id {
			out = append(out, r)
		}
	}
	st.Replays = out
	return st.Save()
}

// ReplayExpiry describes a replay's lifetime.
func (r *ReplayRecord) Expiry() string {
	if r.NeverExpires {
		return "never expires"
	}
	if !time.Now().Before(r.ExpiresAt) {
		return "expired"
	}
	return Expiry(r.ExpiresAt)
}
