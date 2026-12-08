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
// The server therefore never learns the secret or the message key.
package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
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
)

const (
	SecretSize = 32
	nonceSize  = 12

	// MaxCiphertext bounds a single encoded message on the wire.
	MaxCiphertext = 256 << 10
)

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
	raw, err := b64.DecodeString(s)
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

// HashToken is what the server stores and compares against.
func HashToken(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Link formats a shareable room URL. The secret lives in the fragment so
// browsers never send it to the server.
func Link(server string, s Secret) string {
	return strings.TrimRight(server, "/") + "/r#" + s.String()
}

// ParseLink splits a room URL into server base URL and secret.
func ParseLink(link string) (server string, s Secret, err error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment == "" {
		return "", s, errors.New("not a seitan link (expected https://host/r#secret)")
	}
	s, err = ParseSecret(u.Fragment)
	if err != nil {
		return "", s, err
	}
	return u.Scheme + "://" + u.Host, s, nil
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
func (s Secret) Seal(env Envelope) (string, error) {
	pt, err := json.Marshal(env)
	if err != nil {
		return "", err
	}
	return s.sealBytes(pt)
}

func (s Secret) sealBytes(pt []byte) (string, error) {
	aead, err := s.aead()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceSize, nonceSize+len(pt)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := b64.EncodeToString(aead.Seal(nonce, nonce, pt, []byte(s.RoomID())))
	if len(out) > MaxCiphertext {
		return "", fmt.Errorf("message too large (%d bytes encoded, max %d)", len(out), MaxCiphertext)
	}
	return out, nil
}

// Open decrypts and authenticates a ciphertext produced by Seal.
func (s Secret) Open(ct string) (Envelope, error) {
	var env Envelope
	raw, err := b64.DecodeString(ct)
	if err != nil || len(raw) < nonceSize {
		return env, errors.New("malformed ciphertext")
	}
	aead, err := s.aead()
	if err != nil {
		return env, err
	}
	pt, err := aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(s.RoomID()))
	if err != nil {
		return env, errors.New("message failed authentication")
	}
	err = json.Unmarshal(pt, &env)
	return env, err
}

func (s Secret) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(s.messageKey())
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// NewSenderID returns a random participant id.
func NewSenderID() string {
	var b [9]byte
	rand.Read(b[:])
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
}
