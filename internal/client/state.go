package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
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
	return st, nil
}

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
