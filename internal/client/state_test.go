package client

import (
	"errors"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"seitan.chat/internal/protocol"
)

// TestPostedSeqs: our sender id alone doesn't make a message ours; the seq
// must be one we recorded posting (#12).
func TestPostedSeqs(t *testing.T) {
	t.Setenv("SEITAN_STATE", filepath.Join(t.TempDir(), "rooms.json"))
	st, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := protocol.NewSecret()
	if _, err := st.Add("https://x", secret, protocol.RelayNoticeFrom, "n"); !errors.Is(err, ErrReservedName) {
		t.Fatalf("joined as the reserved name: %v", err)
	}
	m, err := st.Add("https://x", secret, "claude", "r")
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordPosted("r", m.SenderID, 2); err != nil {
		t.Fatal(err)
	}
	RecordPosted("r", "other-sid", 3) // stale writer: ignored
	if st, _ = LoadState(); len(st.Rooms["r"].Posted) != 1 {
		t.Fatalf("posted = %v", st.Rooms["r"].Posted)
	}
	c := Dial(st.Rooms["r"])
	seal := func(seq int64, sid string) protocol.StoredMessage {
		ct, _ := secret.Seal(protocol.Envelope{SenderID: sid, From: "claude", Body: "x", SentAt: time.Now()})
		return protocol.StoredMessage{Seq: seq, Ciphertext: ct}
	}
	msgs := DecryptPosted(secret, c.SenderID, c.isPosted, []protocol.StoredMessage{seal(1, "someone"), seal(2, m.SenderID), seal(3, m.SenderID)})
	if msgs[0].Mine || msgs[0].Spoof || !msgs[1].Mine || msgs[1].Spoof || msgs[2].Mine || !msgs[2].Spoof {
		t.Fatalf("got %+v", msgs)
	}
	// The list is bounded; dropped seqs stay ours via the floor.
	mm := &Membership{}
	for i := int64(1); i <= MaxPosted+5; i++ {
		mm.addPosted(i)
	}
	p := mm.postedSet()
	if len(mm.Posted) != MaxPosted || mm.PostedFloor != 5 || !p.has(3) || !p.has(MaxPosted+5) || p.has(MaxPosted+6) {
		t.Fatalf("bounded list: len %d floor %d", len(mm.Posted), mm.PostedFloor)
	}
}

func TestStatePath(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" || runtime.GOOS == "ios" {
		t.Skip("XDG resolution is unix-only")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	xdg := t.TempDir()
	fallback := filepath.Join(home, ".local", "state", "seitan", "rooms.json")
	for _, tc := range []struct{ name, override, xdg, want string }{
		{"xdg set", "", xdg, filepath.Join(xdg, "seitan", "rooms.json")},
		{"xdg unset", "", "", fallback},
		{"xdg relative ignored", "", "rel/state", fallback},
		{"override", "/tmp/x.json", xdg, "/tmp/x.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("SEITAN_STATE", tc.override)
			t.Setenv("XDG_STATE_HOME", tc.xdg)
			got, err := StatePath()
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// TestCorruptStateEntry: a room whose saved secret doesn't parse is dropped
// on load instead of panicking later in Key() (and taking `seitan mcp` down).
func TestCorruptStateEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rooms.json")
	t.Setenv("SEITAN_STATE", path)
	st, err := LoadState()
	if err != nil {
		t.Fatal(err)
	}
	secret, _ := protocol.NewSecret()
	if _, err := st.Add("https://x", secret, "claude", "good"); err != nil {
		t.Fatal(err)
	}
	st.Rooms["bad"] = &Membership{Alias: "bad", Server: "https://x", Secret: "truncat", Name: "claude"}
	st.Rooms["nil"] = nil
	st.Default = "bad"
	if err := st.Save(); err != nil {
		t.Fatal(err)
	}
	st, err = LoadState()
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Rooms) != 1 || st.Rooms["good"] == nil {
		t.Fatalf("rooms = %v", st.Rooms)
	}
	// The default still names the dropped room, so it errors rather than
	// silently falling back to the only remaining room.
	if _, err := st.Get(""); err == nil {
		t.Fatal("Get(\"\") picked another room for a dropped default")
	}
	_ = Dial(st.Rooms["good"]).Secret
}
