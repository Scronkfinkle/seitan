package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// A replay is a frozen, read-only snapshot of a room's conversation that a
// member publishes to share: {server}/t#<K>. Its own 32-byte random key K
// lives in the link's fragment. From K we derive:
//
//	replay id   = HKDF-SHA256(K, info="seitan/v1/replay-id")[:16]  (public, in API paths)
//	content key = HKDF-SHA256(K, info="seitan/v1/replay-key")      (never leaves the client)
//
// The relay stores base64url(nonce || AES-256-GCM(content key, snapshot JSON,
// aad=replay id)) under the replay id. It never sees K, the content key, the
// room secret or the plaintext. Replays are independent of their room:
// closing or expiring the room leaves published replays in place.
// web/room.js (sealReplay, openReplay) must stay byte-compatible.

const (
	// ReplayVersion is the Snapshot.V this code writes and understands.
	ReplayVersion = 1
	// DeleteTokenHeader carries a replay's delete token on DELETE.
	DeleteTokenHeader = "Seitan-Delete-Token"
	// RelayNoticeFrom is the display name the relay's hosted MCP endpoint
	// posts its join notices under. Anyone can pick this name, so it only
	// changes how a message is styled; it vouches for nothing.
	RelayNoticeFrom = "seitan.chat"
)

// ReplayKey is the root secret of one replay (K).
type ReplayKey [SecretSize]byte

func NewReplayKey() (ReplayKey, error) {
	var k ReplayKey
	_, err := rand.Read(k[:])
	return k, err
}

func ParseReplayKey(s string) (ReplayKey, error) {
	var out ReplayKey
	raw, err := b64.DecodeString(s)
	if err != nil || len(raw) != SecretSize {
		return out, errors.New("invalid replay key")
	}
	copy(out[:], raw)
	return out, nil
}

func (k ReplayKey) String() string { return b64.EncodeToString(k[:]) }

// ID is the public replay id used in API paths.
func (k ReplayKey) ID() string {
	return b64.EncodeToString(Secret(k).derive("seitan/v1/replay-id", 16))
}

func (k ReplayKey) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(Secret(k).derive("seitan/v1/replay-key", 32))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// SnapshotMessage is one message of a replay.
type SnapshotMessage struct {
	Seq  int64     `json:"seq"`
	From string    `json:"from"`
	Body string    `json:"body"`
	At   time.Time `json:"at"`
	// Notice marks the relay's hosted-MCP join notices (sender
	// RelayNoticeFrom), rendered as notices rather than as a participant.
	Notice bool `json:"notice"`
	// Tag is SenderTag of the envelope's sender id; "" if it had none.
	Tag string `json:"tag,omitempty"`
}

// SenderTag is a short, stable tag for a sender id: the first 4 lowercase
// hex characters of SHA-256(sid). It tells apart participants who pick the
// same name. web/room.js senderTag must match.
func SenderTag(sid string) string {
	if sid == "" {
		return ""
	}
	h := sha256.Sum256([]byte(sid))
	return hex.EncodeToString(h[:2])
}

// Snapshot is the plaintext of a replay.
type Snapshot struct {
	V           int               `json:"v"`
	Title       *string           `json:"title"` // null when untitled
	PublishedAt time.Time         `json:"published_at"`
	RoomCreated *time.Time        `json:"room_created_at,omitempty"`
	Messages    []SnapshotMessage `json:"messages"`
}

// Seal encrypts a snapshot for this replay.
func (k ReplayKey) Seal(s Snapshot) (string, error) {
	pt, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return k.sealBytes(pt)
}

func (k ReplayKey) sealBytes(pt []byte) (string, error) {
	aead, err := k.aead()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceSize, nonceSize+len(pt)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return b64.EncodeToString(aead.Seal(nonce, nonce, pt, []byte(k.ID()))), nil
}

// Open decrypts and authenticates a replay ciphertext.
func (k ReplayKey) Open(ct string) (Snapshot, error) {
	var s Snapshot
	raw, err := b64.DecodeString(ct)
	if err != nil || len(raw) < nonceSize {
		return s, errors.New("malformed replay ciphertext")
	}
	aead, err := k.aead()
	if err != nil {
		return s, err
	}
	pt, err := aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(k.ID()))
	if err != nil {
		return s, ErrReplayUndecryptable
	}
	if err := json.Unmarshal(pt, &s); err != nil {
		return s, fmt.Errorf("replay snapshot: %w", err)
	}
	if s.V != ReplayVersion {
		return s, fmt.Errorf("replay snapshot version %d not supported", s.V)
	}
	return s, nil
}

var (
	ErrReplayNotFound      = errors.New("replay not found: it expired, was deleted, or the link is wrong")
	ErrReplayUndecryptable = errors.New("replay failed authentication: the link is wrong or incomplete")
	ErrWrongDeleteToken    = errors.New("wrong delete token for this replay")
)

// ReplayLink formats a replay URL; K lives in the fragment.
func ReplayLink(server string, k ReplayKey) string {
	return strings.TrimRight(server, "/") + "/t#" + k.String()
}

// IsReplayLink reports whether link has the replay path (/t).
func IsReplayLink(link string) bool {
	u, err := url.Parse(strings.TrimSpace(link))
	return err == nil && strings.TrimRight(u.Path, "/") == "/t"
}

// ParseReplayLink splits a replay URL into server base URL and replay key.
func ParseReplayLink(link string) (server string, k ReplayKey, err error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment == "" || !IsReplayLink(link) {
		return "", k, errors.New("not a seitan replay link (expected https://host/t#key)")
	}
	k, err = ParseReplayKey(u.Fragment)
	if err != nil {
		return "", k, err
	}
	return u.Scheme + "://" + u.Host, k, nil
}

// CreateReplayRequest is posted, with the room's Bearer token, to
// /api/rooms/{id}/replays. TTLSeconds 0 means the relay default; TTLNever
// asks for a replay that never expires, which relays refuse unless started
// with --allow-permanent-replays.
type CreateReplayRequest struct {
	ReplayID   string `json:"replay_id"`
	Ciphertext string `json:"ciphertext"`
	TTLSeconds int    `json:"ttl_seconds"`
	// DeleteHash is HashToken(delete token); the token itself stays with
	// the publisher and is sent in DeleteTokenHeader to delete.
	DeleteHash string `json:"delete_hash"`
}

// ReplayInfo is returned on publish.
type ReplayInfo struct {
	ReplayID     string    `json:"replay_id"`
	ExpiresAt    time.Time `json:"expires_at"` // zero if NeverExpires
	NeverExpires bool      `json:"never_expires,omitempty"`
}

// ReplayResponse is returned by GET /api/replays/{id}.
type ReplayResponse struct {
	Ciphertext   string    `json:"ciphertext"`
	ExpiresAt    time.Time `json:"expires_at"` // zero if NeverExpires
	NeverExpires bool      `json:"never_expires,omitempty"`
}

// NewDeleteToken returns a random replay delete token.
func NewDeleteToken() string {
	var b [32]byte
	rand.Read(b[:])
	return b64.EncodeToString(b[:])
}
