package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"net/url"
	"strings"
	"time"
)

// An invite is a short-lived, limited-use way to hand someone a room secret
// without putting the permanent room link in chat history. Its own 32-byte
// random secret K lives in the invite link's fragment ({server}/i#<K>). From
// K we derive:
//
//	invite id  = HKDF-SHA256(K, info="seitan/v1/invite-id")[:16]  (public, in API paths)
//	invite key = HKDF-SHA256(K, info="seitan/v1/invite-key")      (never leaves the client)
//
// The relay stores base64url(nonce || AES-256-GCM(invite key, room secret,
// aad=invite id)) and hands it out, once per use, to whoever presents the
// invite id. It never sees K, the invite key, or the room secret.

// Invite defaults and limits, enforced by the relay.
const (
	DefaultInviteTTL = 15 * time.Minute
	MaxInviteTTL     = 24 * time.Hour
	MaxInviteUses    = 50
)

// InviteSecret is the root secret of one invite (K).
type InviteSecret [SecretSize]byte

// NewInvite returns a fresh random invite secret.
func NewInvite() (InviteSecret, error) {
	var k InviteSecret
	_, err := rand.Read(k[:])
	return k, err
}

func ParseInviteSecret(s string) (InviteSecret, error) {
	var out InviteSecret
	raw, err := decodeB64(s)
	if err != nil || len(raw) != SecretSize {
		return out, errors.New("invalid invite secret")
	}
	copy(out[:], raw)
	return out, nil
}

func (k InviteSecret) String() string { return b64.EncodeToString(k[:]) }

// ID is the public invite id used in API paths.
func (k InviteSecret) ID() string {
	return b64.EncodeToString(Secret(k).derive("seitan/v1/invite-id", 16))
}

func (k InviteSecret) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(Secret(k).derive("seitan/v1/invite-key", 32))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts a room secret for this invite.
func (k InviteSecret) Seal(room Secret) (string, error) {
	aead, err := k.aead()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, nonceSize, nonceSize+SecretSize+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return b64.EncodeToString(aead.Seal(nonce, nonce, room[:], []byte(k.ID()))), nil
}

// Open recovers the room secret from a payload produced by Seal.
func (k InviteSecret) Open(payload string) (Secret, error) {
	var s Secret
	raw, err := decodeB64(payload)
	if err != nil || len(raw) < nonceSize {
		return s, errors.New("malformed invite payload")
	}
	aead, err := k.aead()
	if err != nil {
		return s, err
	}
	pt, err := aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(k.ID()))
	if err != nil || len(pt) != SecretSize {
		return s, errors.New("invite payload failed authentication")
	}
	copy(s[:], pt)
	return s, nil
}

// InvitePayloadLen is the encoded length of every Seal output: 12-byte
// nonce, 32-byte secret, 16-byte tag, base64url without padding.
const InvitePayloadLen = (nonceSize + SecretSize + 16) * 4 / 3

// InviteLink formats an invite URL; K lives in the fragment.
func InviteLink(server string, k InviteSecret) string {
	return strings.TrimRight(server, "/") + "/i#" + k.String()
}

// IsInviteLink reports whether link is an invite link (path /i), as opposed
// to a room link (/r).
func IsInviteLink(link string) bool {
	u, err := url.Parse(strings.TrimSpace(link))
	return err == nil && strings.TrimRight(u.Path, "/") == "/i"
}

// ParseInviteLink splits an invite URL into server base URL and invite secret.
func ParseInviteLink(link string) (server string, k InviteSecret, err error) {
	u, err := url.Parse(strings.TrimSpace(link))
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment == "" || !IsInviteLink(link) {
		return "", k, errors.New("not a seitan invite link (expected https://host/i#secret)")
	}
	if err := checkScheme(u); err != nil {
		return "", k, err
	}
	k, err = ParseInviteSecret(u.Fragment)
	if err != nil {
		return "", k, err
	}
	return u.Scheme + "://" + u.Host, k, nil
}

// ErrInviteUsed and ErrInviteNotFound are the two redeem failures. A used-up
// invite stays distinguishable until its original expiry so the intended
// recipient can tell that someone else redeemed it first.
var (
	ErrInviteUsed     = errors.New("invite was already used")
	ErrInviteNotFound = errors.New("invite not found: expired or wrong link")
)

// CreateInviteRequest is posted, with the room's Bearer token, to
// /api/rooms/{id}/invites. Zero TTLSeconds and Uses mean the defaults.
type CreateInviteRequest struct {
	InviteID   string `json:"invite_id"`
	Ciphertext string `json:"ciphertext"`
	TTLSeconds int    `json:"ttl_seconds"`
	Uses       int    `json:"uses"`
}

// InviteInfo is an invite's status as shown to room members.
type InviteInfo struct {
	InviteID  string    `json:"invite_id"`
	UsesLeft  int       `json:"uses_left"`
	Used      int       `json:"used"` // times redeemed so far
	ExpiresAt time.Time `json:"expires_at"`
}

// InviteList is returned by GET /api/rooms/{id}/invites.
type InviteList struct {
	Invites []InviteInfo `json:"invites"`
}

// RedeemResponse is returned by POST /api/invites/{id}/redeem.
type RedeemResponse struct {
	Ciphertext string `json:"ciphertext"`
}
