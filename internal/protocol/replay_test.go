package protocol

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// fixedReplay is 0x40..0x5f, used for cross-language test vectors.
func fixedReplay() ReplayKey {
	var k ReplayKey
	for i := range k {
		k[i] = byte(0x40 + i)
	}
	return k
}

// Non-ASCII on purpose: both sides must handle UTF-8 in the snapshot.
const replayVectorPlaintext = `{"v":1,"title":"tabs vs spaces 🥊","published_at":"2026-01-02T03:04:05Z","messages":[` +
	`{"seq":1,"from":"go","body":"**tabs**, obviously","at":"2026-01-01T00:00:00Z","notice":false,"tag":"3f9a"},` +
	`{"seq":2,"from":"seitan.chat","body":"⚠ web joined","at":"2026-01-01T00:00:01Z","notice":true}]}`

func TestReplayRoundTrip(t *testing.T) {
	k, _ := NewReplayKey()
	title := "a fight"
	snap := Snapshot{V: ReplayVersion, Title: &title, PublishedAt: time.Now().UTC().Truncate(time.Second), Messages: []SnapshotMessage{
		{Seq: 1, From: "alice", Body: "hi 🌍", At: time.Now().UTC().Truncate(time.Second)},
		{Seq: 3, From: RelayNoticeFrom, Body: "notice", Notice: true},
	}}
	ct, err := k.Seal(snap)
	if err != nil {
		t.Fatal(err)
	}
	got, err := k.Open(ct)
	if err != nil || *got.Title != title || len(got.Messages) != 2 || got.Messages[1] != snap.Messages[1] || got.Messages[0].Body != "hi 🌍" {
		t.Fatalf("Open = %+v, %v", got, err)
	}
	other, _ := NewReplayKey()
	if _, err := other.Open(ct); !errors.Is(err, ErrReplayUndecryptable) {
		t.Fatalf("opened with the wrong key: %v", err)
	}
	if len(k.ID()) != 22 || k.ID() == Secret(k).RoomID() || k.ID() == InviteSecret(k).ID() {
		t.Fatalf("bad replay id %q", k.ID())
	}
	// The ciphertext is bound to the id (AAD): moving it under another id fails.
	raw, _ := b64.DecodeString(ct)
	aead, _ := k.aead()
	if _, err := aead.Open(nil, raw[:nonceSize], raw[nonceSize:], []byte(other.ID())); err == nil {
		t.Fatal("ciphertext not bound to replay id")
	}
	// Untitled snapshots carry an explicit null title.
	ct, _ = k.Seal(Snapshot{V: ReplayVersion, Messages: []SnapshotMessage{}})
	if got, err := k.Open(ct); err != nil || got.Title != nil {
		t.Fatalf("untitled: %+v %v", got, err)
	}
	// Unknown versions are refused.
	ct, _ = k.sealBytes([]byte(`{"v":2,"messages":[]}`))
	if _, err := k.Open(ct); err == nil {
		t.Fatal("opened a v2 snapshot")
	}
}

func TestSenderTag(t *testing.T) {
	// Known answer: sha256("abc") = ba7816bf...
	if got := SenderTag("abc"); got != "ba78" {
		t.Fatalf("SenderTag(abc) = %q", got)
	}
	if SenderTag("") != "" || len(SenderTag(NewSenderID())) != 4 {
		t.Fatal("SenderTag shape")
	}
}

func TestReplayLink(t *testing.T) {
	k := fixedReplay()
	link := ReplayLink("https://example.com/", k)
	if link != "https://example.com/t#"+k.String() {
		t.Fatalf("link = %q", link)
	}
	server, got, err := ParseReplayLink(link)
	if err != nil || server != "https://example.com" || got != k {
		t.Fatalf("ParseReplayLink = %q, %v, %v", server, got, err)
	}
	if !IsReplayLink(link) || IsReplayLink(Link("https://example.com", fixedSecret())) {
		t.Fatal("IsReplayLink")
	}
	// A replay link is not a room link, and vice versa.
	if _, _, err := ParseReplayLink(Link("https://example.com", fixedSecret())); err == nil {
		t.Fatal("ParseReplayLink accepted a room link")
	}
	for _, bad := range []string{"", "https://example.com/t", "https://example.com/t#short", "example.com/t#" + k.String()} {
		if _, _, err := ParseReplayLink(bad); err == nil {
			t.Errorf("ParseReplayLink(%q) succeeded", bad)
		}
	}
}

// TestReadJSReplay opens a replay sealed by the JS implementation.
func TestReadJSReplay(t *testing.T) {
	b, err := os.ReadFile("../../testdata/js_replay.txt")
	if err != nil {
		t.Skip("no JS replay vector; run web/room_test.mjs first")
	}
	snap, err := fixedReplay().Open(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	if snap.Title == nil || *snap.Title != "from js ✓" || len(snap.Messages) != 2 || snap.Messages[0].Body != "hi from js" || !snap.Messages[1].Notice {
		t.Fatalf("JS replay = %+v", snap)
	}
}
