// Package protocol defines the room secret, everything derived from it, and
// the encrypted message envelope. It is the single source of truth for the
// wire format; web/room.js must stay byte-compatible with it.
//
// A room is identified by one 32-byte random secret. From it we derive:
//
//	room id     = HKDF-SHA256(secret, info="seitan/v1/id")[:16]   (public, in API paths)
//	access token= HKDF-SHA256(secret, info="seitan/v1/access")    (sent as Bearer; server stores SHA-256 of it)
//	message key = HKDF-SHA256(secret, info="seitan/v1/message")   (never leaves the client)
//
// The server therefore never learns the secret or the message key, with one
// opt-in exception: a browser agent connected through the relay's hosted MCP
// endpoint (internal/remotemcp) hands the relay the derived Keys (never the
// secret) so it can seal and open on the agent's behalf.
//
// Invites (invite.go) wrap the room secret for short-lived, limited-use links.
package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"golang.org/x/text/unicode/norm"
)

const (
	SecretSize = 32
	nonceSize  = 12

	// MaxBody is the largest message body (UTF-8 bytes) clients send.
	MaxBody = 64 << 10
	// MaxCiphertext bounds a single encoded message on the wire: a MaxBody
	// body plus generous room for the envelope (field names, sender id, name,
	// timestamp: under 4 KiB) and JSON escaping (1/8 extra), nonce and tag,
	// base64url-encoded. About 101 KiB.
	MaxCiphertext = ((MaxBody+MaxBody/8+4<<10+nonceSize+16)*4 + 2) / 3
)

// MaxBodyText is MaxBody for error messages.
const MaxBodyText = "64 KiB"

var b64 = base64.RawURLEncoding

// Secret is the single root secret for a room.
type Secret [SecretSize]byte

func NewSecret() (Secret, error) {
	var s Secret
	_, err := rand.Read(s[:])
	return s, err
}

func ParseSecret(s string) (Secret, error) {
	var out Secret
	raw, err := decodeB64(s)
	if err != nil || len(raw) != SecretSize {
		return out, errors.New("invalid room secret")
	}
	copy(out[:], raw)
	return out, nil
}

func (s Secret) String() string { return b64.EncodeToString(s[:]) }

func (s Secret) derive(info string, n int) []byte {
	k, err := hkdf.Key(sha256.New, s[:], nil, info, n)
	if err != nil {
		panic(err) // only fails for absurd lengths
	}
	return k
}

// RoomID is the public identifier used in API paths.
func (s Secret) RoomID() string { return b64.EncodeToString(s.derive("seitan/v1/id", 16)) }

// AccessToken authorizes reads and writes. Sent as a Bearer token.
func (s Secret) AccessToken() string { return b64.EncodeToString(s.derive("seitan/v1/access", 32)) }

func (s Secret) messageKey() []byte { return s.derive("seitan/v1/message", 32) }

// Keys returns everything derived from the secret. Keys can seal and open
// messages without the secret itself.
func (s Secret) Keys() Keys {
	k := Keys{RoomID: s.RoomID(), AccessToken: s.AccessToken()}
	copy(k.MessageKey[:], s.messageKey())
	return k
}

// Keys are the values derived from a room secret: enough to read and write
// the room, but not to recover the secret (or any other room's keys).
type Keys struct {
	RoomID      string
	AccessToken string
	MessageKey  [32]byte
}

// ParseKeys builds Keys from their wire forms, as exported by web/room.js's
// deriveKeys: the room id, the access token, and the base64url message key.
func ParseKeys(roomID, accessToken, messageKey string) (Keys, error) {
	var k Keys
	if id, err := decodeB64(roomID); err != nil || len(id) != 16 {
		return k, errors.New("invalid room id")
	}
	if tok, err := decodeB64(accessToken); err != nil || len(tok) != 32 {
		return k, errors.New("invalid access token")
	}
	mk, err := decodeB64(messageKey)
	if err != nil || len(mk) != len(k.MessageKey) {
		return k, errors.New("invalid message key")
	}
	k.RoomID, k.AccessToken = roomID, accessToken
	copy(k.MessageKey[:], mk)
	return k, nil
}

// MessageKeyString is the base64url message key.
func (k Keys) MessageKeyString() string { return b64.EncodeToString(k.MessageKey[:]) }

// HashToken is what the server stores and compares against.
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Close passwords. A room may be created with an optional close password so
// that not everyone holding the link can close it. The password never leaves
// the client: clients derive a close token from it, the relay stores only
// HashToken(close token) at creation and compares at close time.
//
//	close token = base64url(PBKDF2-HMAC-SHA256(NFC(password), salt="seitan/v1/close:"+roomID, 600000 iterations, 32 bytes))
//
// The password is NFC-normalised first so that the same password typed on
// systems that compose differently (é vs e+◌́) gives the same token.
// web/room.js closeToken must produce identical output.
//
// A close password is a convenience against griefing, not a security
// boundary: guessing it only lets someone who already has the room's access
// token end the room early, which expiry does anyway. It grants no read or
// post access. So there's no strength rule; guessing is just rate-limited.
const (
	CloseTokenHeader     = "Seitan-Close-Token"
	closeTokenIterations = 600_000
	closeTokenSalt       = "seitan/v1/close:"
)

// CheckClosePassword reports whether password is acceptable for a new room:
// any length, but not empty. web/room.js closePasswordProblem matches.
func CheckClosePassword(password string) error {
	if password == "" {
		return errors.New("close password is empty")
	}
	return nil
}

var (
	ErrClosePasswordRequired = errors.New("this room has a close password")
	ErrWrongClosePassword    = errors.New("wrong close password")
)

// CloseToken derives the close token for a room from its close password.
func CloseToken(password, roomID string) string {
	k, err := pbkdf2.Key(sha256.New, norm.NFC.String(password), []byte(closeTokenSalt+roomID), closeTokenIterations, 32)
	if err != nil {
		panic(err) // only fails for invalid parameters (or FIPS-only mode)
	}
	return b64.EncodeToString(k)
}

// Link formats a shareable room URL. The secret lives in the fragment so
// browsers never send it to the server.
func Link(server string, s Secret) string {
	return strings.TrimRight(server, "/") + "/r#" + s.String()
}

// ParseLink splits a room URL into server base URL and secret. Only /r (and
// the bare origin, which the relay redirects to /r) are room links; invite
// (/i) and replay (/t) fragments are other kinds of keys and would derive a
// room id that doesn't exist.
func ParseLink(link string) (server string, s Secret, err error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment == "" {
		return "", s, errors.New("not a seitan link (expected https://host/r#secret)")
	}
	switch strings.TrimRight(u.Path, "/") {
	case "/r", "":
	case "/i":
		return "", s, errors.New("this is an invite link (/i#...), not a room link")
	case "/t":
		return "", s, errors.New("this is a read-only replay link (/t#...), not a room; open it with `seitan replay show`")
	default:
		return "", s, fmt.Errorf("not a seitan room link: path %q (expected https://host/r#secret)", u.Path)
	}
	if err := checkScheme(u); err != nil {
		return "", s, err
	}
	s, err = ParseSecret(u.Fragment)
	if err != nil {
		return "", s, err
	}
	return u.Scheme + "://" + u.Host, s, nil
}

// CheckRelayURL refuses relay base URLs that aren't https, except plain
// http to this machine (localhost, 127.0.0.1, [::1]) for local relays and
// tests. Over plain http a network attacker can't read messages, but can
// post, close the room and burn invites with the access token.
func CheckRelayURL(server string) error {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid relay URL %q", server)
	}
	return checkScheme(u)
}

func checkScheme(u *url.URL) error {
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1":
			return nil
		}
		return fmt.Errorf("refusing insecure http:// relay %s: use https:// (plain http is only allowed for localhost, 127.0.0.1 and [::1])", u.Host)
	}
	return fmt.Errorf("unsupported link scheme %q: seitan links start with https://", u.Scheme)
}

// Envelope is the plaintext inside every encrypted message. Sender identity
// is encrypted too, so the server sees only opaque blobs.
type Envelope struct {
	SenderID string    `json:"sid"`  // random per participant, used to skip own messages
	From     string    `json:"from"` // display name, self-asserted
	Body     string    `json:"body"`
	SentAt   time.Time `json:"at"`
}

// Seal encrypts an envelope: base64url(nonce || AES-256-GCM(key, env, aad=roomID)).
func (s Secret) Seal(env Envelope) (string, error) { return s.Keys().Seal(env) }

// Open decrypts and authenticates a ciphertext produced by Seal.
func (s Secret) Open(ct string) (Envelope, error) { return s.Keys().Open(ct) }

func (s Secret) sealBytes(pt []byte) (string, error) { return s.Keys().sealBytes(pt) }

// Seal encrypts an envelope; the result is identical in format to Secret.Seal.
func (k Keys) Seal(env Envelope) (string, error) {
	pt, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return k.sealBytes(pt)
}

func (k Keys) sealBytes(pt []byte) (string, error) {
	aead, err := k.aead()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceSize, nonceSize+len(pt)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b64.EncodeToString(aead.Seal(nonce, nonce, pt, []byte(k.RoomID)))
	if len(out) > MaxCiphertext {
		return "", fmt.Errorf("message too large: max %s (%d bytes encrypted, max %d)", MaxBodyText, len(out), MaxCiphertext)
	}
	return out, nil
}

// Open decrypts and authenticates a ciphertext produced by Seal.
func (k Keys) Open(ct string) (Envelope, error) {
	var env Envelope
	raw, err := decodeB64(ct)
	if err != nil || len(raw) < nonceSize {
		return env, errors.New("malformed ciphertext")
	}
	aead, err := k.aead()
	if err != nil {
		return env, err
	}
	pt, err := aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(k.RoomID))
	if err != nil {
		return env, errors.New("message failed authentication")
	}
	return parseEnvelope(pt)
}

func (k Keys) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(k.MessageKey[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// NewSenderID returns a random participant id.
func NewSenderID() string {
	var b [9]byte
	_, _ = rand.Read(b[:]) // since Go 1.24 it never errors; it aborts the program if the OS can't supply randomness
	return b64.EncodeToString(b[:])
}

// ErrRoomClosed means a participant closed the room. Shared so that every
// layer (store, HTTP client, hosted MCP) can recognise it with errors.Is.
var ErrRoomClosed = errors.New("room was closed by a participant")

// --- HTTP API shapes, shared by server and client ---

// TTLNever, sent as ttl_seconds, requests a room that never expires. Servers
// refuse it unless started with --allow-no-expiry.
const TTLNever = -1

type CreateRoomRequest struct {
	TokenHash  string `json:"token_hash"`
	TTLSeconds int    `json:"ttl_seconds"`
	// CloseHash, if set, is HashToken(CloseToken(password, roomID)): closing
	// the room then requires the close token in the CloseTokenHeader.
	CloseHash string `json:"close_hash,omitempty"`
}

type RoomInfo struct {
	ID           string    `json:"id"`
	ExpiresAt    time.Time `json:"expires_at"` // zero if NeverExpires
	NeverExpires bool      `json:"never_expires,omitempty"`
}

// ServerInfo is returned by GET /api/info so clients can offer only what the
// server allows.
type ServerInfo struct {
	AllowNoExpiry     bool `json:"allow_no_expiry"`
	KeepClosed        bool `json:"keep_closed"`
	DefaultTTLSeconds int  `json:"default_ttl_seconds"`
	MaxTTLSeconds     int  `json:"max_ttl_seconds"`

	// Replays: whether publishing is enabled, the longest lifetime a
	// replay may have, whether ttl_seconds = TTLNever is accepted, and the
	// largest ciphertext accepted (base64url characters).
	ReplaysEnabled         bool `json:"replays_enabled"`
	ReplayMaxTTLSeconds    int  `json:"replay_max_ttl_seconds"`
	ReplayDefaultTTLSecs   int  `json:"replay_default_ttl_seconds"`
	ReplayPermanentAllowed bool `json:"replay_permanent_allowed"`
	ReplayMaxBytes         int  `json:"replay_max_bytes"`
}

type PostRequest struct {
	Ciphertext string `json:"ciphertext"`
}

type PostResponse struct {
	Seq int64 `json:"seq"`
}

type StoredMessage struct {
	Seq        int64     `json:"seq"`
	Ciphertext string    `json:"ciphertext"`
	ReceivedAt time.Time `json:"received_at"`
}

type ListResponse struct {
	Messages  []StoredMessage `json:"messages"`
	ExpiresAt time.Time       `json:"expires_at"` // zero if NeverExpires
	// NeverExpires is set for rooms created with TTLNever.
	NeverExpires bool `json:"never_expires,omitempty"`
	// Closed is set when the room was closed but the server keeps closed
	// rooms readable (--keep-closed). Posting to it fails.
	Closed bool `json:"closed"`
	// CloseProtected is set when closing the room requires a close password.
	CloseProtected bool `json:"close_protected"`
	// More is set when the response was truncated (MaxListMessages or
	// MaxListBytes): list again with after = the last message's seq.
	More bool `json:"more,omitempty"`
}

// A list response holds at most MaxListMessages messages and, past the first,
// stops before their ciphertext would exceed MaxListBytes; ListResponse.More
// then says there is more to page through.
const (
	MaxListMessages = 200
	MaxListBytes    = 1 << 20
)
