package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"seitan.chat/internal/protocol"
)

// Replays are published, read-only snapshots of a conversation (see
// internal/protocol/replay.go). Unlike rooms they are independent of any
// room's lifetime and, with a replay directory, survive restarts: each one is
// a file holding only its ciphertext, expiry and delete hash.

var (
	ErrReplayNotFound      = protocol.ErrReplayNotFound
	ErrWrongDeleteToken    = protocol.ErrWrongDeleteToken
	ErrReplaysDisabled     = errors.New("this relay does not accept replays")
	ErrReplayTooLarge      = errors.New("replay too large")
	ErrReplayTTL           = errors.New("invalid replay lifetime")
	ErrPermanentReplayOff  = errors.New("this relay does not allow replays that never expire")
	ErrBadReplay           = errors.New("invalid replay")
	errReplayStorageFailed = errors.New("could not store replay")
)

// ReplayLimits bound what the relay accepts. Zero fields mean the default.
type ReplayLimits struct {
	// Disabled refuses all new replays (existing ones stay readable).
	Disabled bool
	// MaxTTL is the longest lifetime a replay may ask for (default 30 days).
	MaxTTL time.Duration
	// DefaultTTL applies when a client sends ttl_seconds = 0 (default 7
	// days, capped at MaxTTL).
	DefaultTTL time.Duration
	// AllowPermanent accepts ttl_seconds = protocol.TTLNever.
	AllowPermanent bool
	// MaxBytes caps one replay's ciphertext (default 8 MiB).
	MaxBytes int
	// MaxReplays and MaxTotalBytes cap the whole relay.
	MaxReplays    int
	MaxTotalBytes int
}

var DefaultReplayLimits = ReplayLimits{
	MaxTTL:     30 * 24 * time.Hour,
	DefaultTTL: 7 * 24 * time.Hour,
	MaxBytes:   8 << 20,
	MaxReplays: 10_000,
	// Replays are held in memory as well as on disk, so keep this well
	// below the process's memory budget alongside rooms' MaxTotalBytes.
	MaxTotalBytes: 512 << 20,
}

func (l ReplayLimits) withDefaults() ReplayLimits {
	d := DefaultReplayLimits
	if l.MaxTTL == 0 {
		l.MaxTTL = d.MaxTTL
	}
	if l.DefaultTTL == 0 {
		l.DefaultTTL = d.DefaultTTL
	}
	l.DefaultTTL = min(l.DefaultTTL, l.MaxTTL)
	if l.MaxBytes == 0 {
		l.MaxBytes = d.MaxBytes
	}
	if l.MaxReplays == 0 {
		l.MaxReplays = d.MaxReplays
	}
	if l.MaxTotalBytes == 0 {
		l.MaxTotalBytes = d.MaxTotalBytes
	}
	return l
}

// replayIDRe is the only shape of id that ever reaches the filesystem:
// 16 bytes, base64url without padding.
var replayIDRe = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)

// replayCTRe checks a ciphertext's charset (base64url, no padding).
var replayCTRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ValidReplayID reports whether id is a well-formed replay id.
func ValidReplayID(id string) bool { return replayIDRe.MatchString(id) }

// replayRecord is a stored replay, and also the on-disk file format.
type replayRecord struct {
	Ciphertext string    `json:"ciphertext"`
	ExpiresAt  time.Time `json:"expires_at"` // zero = never expires
	DeleteHash string    `json:"delete_hash"`
}

// ReplayStore holds replays in memory and, if dir is set, mirrors each one
// to <dir>/<replay id>.json.
type ReplayStore struct {
	mu         sync.Mutex
	replays    map[string]*replayRecord
	totalBytes int
	limits     ReplayLimits
	dir        string
	now        func() time.Time
}

// NewReplayStore creates a store. With dir set it creates the directory
// (0700) if needed and loads every unexpired replay found there.
func NewReplayStore(l ReplayLimits, dir string) (*ReplayStore, error) {
	rs := &ReplayStore{replays: map[string]*replayRecord{}, limits: l.withDefaults(), dir: dir, now: time.Now}
	if dir == "" {
		return rs, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("replay dir: %w", err)
	}
	if err := rs.load(); err != nil {
		return nil, err
	}
	return rs, nil
}

func (rs *ReplayStore) Limits() ReplayLimits { return rs.limits }

// load reads the replay directory. Files that aren't <valid id>.json are
// ignored; leftover temp files from an interrupted write and expired or
// corrupt replays are removed.
func (rs *ReplayStore) load() error {
	entries, err := os.ReadDir(rs.dir)
	if err != nil {
		return fmt.Errorf("replay dir: %w", err)
	}
	loaded, dropped := 0, 0
	for _, e := range entries {
		name := e.Name()
		if strings.HasPrefix(name, ".tmp-") && e.Type().IsRegular() {
			os.Remove(filepath.Join(rs.dir, name))
			continue
		}
		id, ok := strings.CutSuffix(name, ".json")
		if !ok || !ValidReplayID(id) || !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(rs.dir, name)
		b, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read replay: %w", pathless(err))
		}
		var rec replayRecord
		if json.Unmarshal(b, &rec) != nil || rec.Ciphertext == "" || !tokenHashRe.MatchString(rec.DeleteHash) || rs.expired(rec.ExpiresAt) {
			os.Remove(path)
			dropped++
			continue
		}
		rs.replays[id] = &rec
		rs.totalBytes += len(rec.Ciphertext)
		loaded++
	}
	slog.Info("replays loaded", "count", loaded, "dropped", dropped)
	return nil
}

// pathless strips the file path (which contains a replay id) from fs errors
// so they can be logged.
func pathless(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Op, pe.Err)
	}
	var le *os.LinkError
	if errors.As(err, &le) {
		return fmt.Errorf("%s: %w", le.Op, le.Err)
	}
	return err
}

func (rs *ReplayStore) expired(at time.Time) bool {
	return !at.IsZero() && !rs.now().Before(at)
}

func (rs *ReplayStore) path(id string) string { return filepath.Join(rs.dir, id+".json") }

// write stores a record atomically: temp file (0600) in the same directory,
// fsync, rename.
func (rs *ReplayStore) write(id string, rec *replayRecord) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(rs.dir, ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), rs.path(id))
}

func (rs *ReplayStore) remove(id string) {
	if rs.dir == "" {
		return
	}
	if err := os.Remove(rs.path(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		slog.Error("remove replay", "err", pathless(err))
	}
}

// ttlToExpiry validates a requested lifetime in seconds: 0 is the default,
// protocol.TTLNever only if allowed, otherwise 1..MaxTTL. Longer requests
// are refused rather than silently shortened.
func (rs *ReplayStore) ttlToExpiry(secs int) (time.Time, error) {
	ttl := time.Duration(secs) * time.Second
	switch {
	case secs == protocol.TTLNever:
		if !rs.limits.AllowPermanent {
			return time.Time{}, ErrPermanentReplayOff
		}
		return time.Time{}, nil
	case secs == 0:
		ttl = rs.limits.DefaultTTL
	case secs < 0 || ttl > rs.limits.MaxTTL || int64(secs) > int64(rs.limits.MaxTTL/time.Second):
		return time.Time{}, fmt.Errorf("%w: at most %s", ErrReplayTTL, roughDays(rs.limits.MaxTTL))
	}
	return rs.now().Add(ttl).UTC(), nil
}

func roughDays(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return d.String()
}

// Put stores a new replay. ttlSeconds: 0 default, protocol.TTLNever for
// never (if allowed).
func (rs *ReplayStore) Put(id, ciphertext, deleteHash string, ttlSeconds int) (protocol.ReplayInfo, error) {
	if rs.limits.Disabled {
		return protocol.ReplayInfo{}, ErrReplaysDisabled
	}
	if !ValidReplayID(id) || !tokenHashRe.MatchString(deleteHash) || len(ciphertext) < 32 || !replayCTRe.MatchString(ciphertext) {
		return protocol.ReplayInfo{}, ErrBadReplay
	}
	if len(ciphertext) > rs.limits.MaxBytes {
		return protocol.ReplayInfo{}, ErrReplayTooLarge
	}
	expiresAt, err := rs.ttlToExpiry(ttlSeconds)
	if err != nil {
		return protocol.ReplayInfo{}, err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if _, ok := rs.liveLocked(id); ok {
		return protocol.ReplayInfo{}, ErrExists
	}
	if len(rs.replays) >= rs.limits.MaxReplays || rs.totalBytes+len(ciphertext) > rs.limits.MaxTotalBytes {
		return protocol.ReplayInfo{}, ErrFull
	}
	rec := &replayRecord{Ciphertext: ciphertext, ExpiresAt: expiresAt, DeleteHash: deleteHash}
	if rs.dir != "" {
		// Written under the lock so a concurrent delete of the same id
		// can't interleave with the rename. Replays are rare and small.
		if err := rs.write(id, rec); err != nil {
			slog.Error("write replay", "err", pathless(err))
			return protocol.ReplayInfo{}, errReplayStorageFailed
		}
	}
	rs.replays[id] = rec
	rs.totalBytes += len(ciphertext)
	return protocol.ReplayInfo{ReplayID: id, ExpiresAt: expiresAt, NeverExpires: expiresAt.IsZero()}, nil
}

func (rs *ReplayStore) liveLocked(id string) (*replayRecord, bool) {
	rec, ok := rs.replays[id]
	if !ok {
		return nil, false
	}
	if rs.expired(rec.ExpiresAt) {
		rs.deleteLocked(id, rec)
		return nil, false
	}
	return rec, true
}

func (rs *ReplayStore) deleteLocked(id string, rec *replayRecord) {
	delete(rs.replays, id)
	rs.totalBytes -= len(rec.Ciphertext)
	rs.remove(id)
}

// Get returns a replay's ciphertext and expiry. Knowing the id implies
// knowing the replay key, so no token is needed.
func (rs *ReplayStore) Get(id string) (protocol.ReplayResponse, error) {
	if !ValidReplayID(id) {
		return protocol.ReplayResponse{}, ErrReplayNotFound
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rec, ok := rs.liveLocked(id)
	if !ok {
		return protocol.ReplayResponse{}, ErrReplayNotFound
	}
	return protocol.ReplayResponse{Ciphertext: rec.Ciphertext, ExpiresAt: rec.ExpiresAt, NeverExpires: rec.ExpiresAt.IsZero()}, nil
}

// Delete removes a replay given its delete token.
func (rs *ReplayStore) Delete(id, deleteToken string) error {
	if !ValidReplayID(id) {
		return ErrReplayNotFound
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rec, ok := rs.liveLocked(id)
	if !ok {
		return ErrReplayNotFound
	}
	if deleteToken == "" || subtle.ConstantTimeCompare([]byte(rec.DeleteHash), []byte(protocol.HashToken(deleteToken))) != 1 {
		return ErrWrongDeleteToken
	}
	rs.deleteLocked(id, rec)
	return nil
}

// Sweep drops expired replays (and their files). Run periodically.
func (rs *ReplayStore) Sweep() {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	for id := range rs.replays {
		rs.liveLocked(id)
	}
}

// Len is the number of stored replays (for tests).
func (rs *ReplayStore) Len() int {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return len(rs.replays)
}
