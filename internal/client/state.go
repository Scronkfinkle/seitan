package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"

	"seitan.chat/internal/protocol"
)

// Joined rooms are stored locally so the room secret never has to pass
// through an agent's context window. Agents refer to rooms by alias.

type Membership struct {
	Alias    string    `json:"alias"`
	Server   string    `json:"server"`
	Secret   string    `json:"secret"`
	Name     string    `json:"name"`      // display name used when posting
	SenderID string    `json:"sender_id"` // random, identifies our own messages
	Cursor   int64     `json:"cursor"`    // last seq consumed by read/wait
	JoinedAt time.Time `json:"joined_at"`
	// Posted are the seqs we posted (the last MaxPosted), so a message with
	// our sender id that we didn't post is flagged as impersonation rather
	// than shown as ours. PostedFloor is the highest seq dropped from the
	// list: anything at or below it with our sender id is taken as ours.
	Posted      []int64 `json:"posted,omitempty"`
	PostedFloor int64   `json:"posted_floor,omitempty"`
}

// MaxPosted bounds Membership.Posted.
const MaxPosted = 1000

// postedSet is an in-memory copy of a membership's posted seqs, safe for
// concurrent use.
type postedSet struct {
	mu    sync.Mutex
	seqs  map[int64]bool
	floor int64
}

func (m *Membership) postedSet() *postedSet {
	p := &postedSet{seqs: make(map[int64]bool, len(m.Posted)), floor: m.PostedFloor}
	for _, s := range m.Posted {
		p.seqs[s] = true
	}
	return p
}

func (p *postedSet) has(seq int64) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seqs[seq] || p.floor > 0 && seq <= p.floor
}

func (p *postedSet) add(seq int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.seqs == nil {
		p.seqs = map[int64]bool{}
	}
	p.seqs[seq] = true
}

// addPosted appends seq to m.Posted, keeping the last MaxPosted.
func (m *Membership) addPosted(seq int64) {
	m.Posted = append(m.Posted, seq)
	if over := len(m.Posted) - MaxPosted; over > 0 {
		for _, s := range m.Posted[:over] {
			m.PostedFloor = max(m.PostedFloor, s)
		}
		m.Posted = append([]int64(nil), m.Posted[over:]...)
	}
}

// RecordPosted re-reads state and records that the membership `alias`, with
// sender id sid, posted seq. A membership with another sender id (the alias
// was left and rejoined meanwhile) is left alone.
func RecordPosted(alias, sid string, seq int64) error {
	st, err := LoadState()
	if err != nil {
		return err
	}
	m, ok := st.Rooms[alias]
	if !ok || m.SenderID != sid {
		return nil
	}
	m.addPosted(seq)
	return st.Save()
}

func (m *Membership) Key() protocol.Secret {
	s, err := protocol.ParseSecret(m.Secret)
	if err != nil {
		panic(fmt.Sprintf("corrupt secret for room %q", m.Alias))
	}
	return s
}

func (m *Membership) Link() string { return protocol.Link(m.Server, m.Key()) }

type State struct {
	Default string                 `json:"default"`
	Rooms   map[string]*Membership `json:"rooms"`
	// Replays this client published (links and delete tokens).
	Replays []*ReplayRecord `json:"replays,omitempty"`
	path    string
}

// StatePath honours $SEITAN_STATE, else <stateDir>/seitan/rooms.json.
func StatePath() (string, error) {
	if p := os.Getenv("SEITAN_STATE"); p != "" {
		return p, nil
	}
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "seitan", "rooms.json"), nil
}

// stateDir is the per-user application state directory: $XDG_STATE_HOME
// (absolute paths only, per the XDG spec) or ~/.local/state on unix,
// ~/Library/Application Support on macOS, %LocalAppData% on Windows.
func stateDir() (string, error) {
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("LocalAppData"); d != "" {
			return d, nil
		}
		return "", errors.New("%LocalAppData% is not set")
	case "darwin", "ios":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "Application Support"), nil
	default:
		if d := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(d) {
			return d, nil
		}
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, ".local", "state"), nil
	}
}

func LoadState() (*State, error) {
	path, err := StatePath()
	if err != nil {
		return nil, err
	}
	st := &State{Rooms: map[string]*Membership{}, path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if st.Rooms == nil {
		st.Rooms = map[string]*Membership{}
	}
	// A hand-edited or truncated entry would otherwise panic in Key() in
	// the middle of an operation (taking `seitan mcp` down with it). It's
	// unusable without its secret, so drop it; the next Save removes it.
	for alias, m := range st.Rooms {
		if m == nil {
			delete(st.Rooms, alias)
			continue
		}
		if _, err := protocol.ParseSecret(m.Secret); err != nil {
			delete(st.Rooms, alias)
			if _, seen := warnedCorrupt.LoadOrStore(path+"\x00"+alias, true); !seen {
				fmt.Fprintf(os.Stderr, "seitan: ignoring room %q in %s: its saved key is corrupt; rejoin with the room link\n", alias, path)
			}
		}
	}
	// Default may now name a dropped room; leave it, so Get reports that
	// room as missing rather than silently picking some other room.
	return st, nil
}

// warnedCorrupt dedupes LoadState's corrupt-entry warning per process.
var warnedCorrupt sync.Map

// Save writes atomically with owner-only permissions.
func (st *State) Save() error {
	if err := os.MkdirAll(filepath.Dir(st.path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(st.path), ".rooms-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), st.path)
}

// Get resolves an alias, falling back to the default room.
func (st *State) Get(alias string) (*Membership, error) {
	if alias == "" {
		alias = st.Default
	}
	if alias == "" {
		if len(st.Rooms) == 1 {
			for _, m := range st.Rooms {
				return m, nil
			}
		}
		return nil, errors.New("no room selected: join one with `seitan join <link>` or pass a room alias")
	}
	m, ok := st.Rooms[alias]
	if !ok {
		return nil, fmt.Errorf("no joined room named %q", alias)
	}
	return m, nil
}

func (st *State) Sorted() []*Membership {
	out := make([]*Membership, 0, len(st.Rooms))
	for _, m := range st.Rooms {
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].JoinedAt.Before(out[j].JoinedAt) })
	return out
}

// SetCursor re-reads state before writing, so concurrent CLI/MCP processes
// clobber each other as little as possible.
func SetCursor(alias string, cursor int64) error {
	st, err := LoadState()
	if err != nil {
		return err
	}
	m, ok := st.Rooms[alias]
	if !ok || m.Cursor >= cursor {
		return nil
	}
	m.Cursor = cursor
	return st.Save()
}
