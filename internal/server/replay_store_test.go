package server

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"seitan.chat/internal/protocol"
)

func replayID(t *testing.T) string {
	t.Helper()
	k, _ := protocol.NewReplayKey()
	return k.ID()
}

// Expired replays vanish on access and in the sweep, files included, and
// aren't loaded after a restart.
func TestReplayExpiryAndSweep(t *testing.T) {
	dir := t.TempDir()
	rs, err := NewReplayStore(DefaultReplayLimits, dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	rs.now = func() time.Time { return now }
	ct := strings.Repeat("A", 64)
	short, long, swept := replayID(t), replayID(t), replayID(t)
	for id, ttl := range map[string]int{short: 3600, long: 7200, swept: 3600} {
		if _, err := rs.Put(id, ct, protocol.HashToken("t"), ttl); err != nil {
			t.Fatal(err)
		}
	}
	if rs.totalBytes != 3*len(ct) {
		t.Fatalf("bytes %d", rs.totalBytes)
	}
	now = now.Add(time.Hour)
	if _, err := rs.Get(short); !errors.Is(err, ErrReplayNotFound) {
		t.Fatalf("expired replay served: %v", err)
	}
	if err := rs.Delete(short, "t"); !errors.Is(err, ErrReplayNotFound) {
		t.Fatalf("expired replay deletable: %v", err)
	}
	rs.Sweep()
	if rs.Len() != 1 || rs.totalBytes != len(ct) {
		t.Fatalf("after sweep: %d replays, %d bytes", rs.Len(), rs.totalBytes)
	}
	for _, id := range []string{short, swept} {
		if _, err := os.Stat(filepath.Join(dir, id+".json")); !os.IsNotExist(err) {
			t.Errorf("file of expired replay left behind")
		}
	}
	if _, err := rs.Get(long); err != nil {
		t.Fatal(err)
	}

	// A replay that expires while the relay is down isn't loaded, and its
	// file is removed at startup.
	rs2, err := NewReplayStore(DefaultReplayLimits, dir)
	if err != nil {
		t.Fatal(err)
	}
	rs2.now = func() time.Time { return now }
	if rs2.Len() != 1 {
		t.Fatalf("loaded %d", rs2.Len())
	}
	later := now.Add(2 * time.Hour)
	rs3 := &ReplayStore{replays: map[string]*replayRecord{}, limits: DefaultReplayLimits.withDefaults(), dir: dir, now: func() time.Time { return later }}
	if err := rs3.load(); err != nil {
		t.Fatal(err)
	}
	if rs3.Len() != 0 {
		t.Fatal("expired replay loaded")
	}
	if _, err := os.Stat(filepath.Join(dir, long+".json")); !os.IsNotExist(err) {
		t.Fatal("expired file not removed at startup")
	}
}

func TestReplayTotalBytesCap(t *testing.T) {
	l := DefaultReplayLimits
	l.MaxTotalBytes = 100
	rs, _ := NewReplayStore(l, "")
	if _, err := rs.Put(replayID(t), strings.Repeat("A", 60), protocol.HashToken("t"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := rs.Put(replayID(t), strings.Repeat("A", 60), protocol.HashToken("t"), 0); !errors.Is(err, ErrFull) {
		t.Fatalf("over byte cap: %v", err)
	}
}

func TestReplayInputValidation(t *testing.T) {
	rs, _ := NewReplayStore(DefaultReplayLimits, "")
	id, h := replayID(t), protocol.HashToken("t")
	for name, args := range map[string][3]string{
		"short ct":   {id, "AAAA", h},
		"bad chars":  {id, strings.Repeat("A", 40) + "+/=", h},
		"bad hash":   {id, strings.Repeat("A", 64), "XYZ"},
		"upper hash": {id, strings.Repeat("A", 64), strings.ToUpper(h)},
	} {
		if _, err := rs.Put(args[0], args[1], args[2], 0); !errors.Is(err, ErrBadReplay) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := rs.Put(id, strings.Repeat("A", 64), h, 1<<62); !errors.Is(err, ErrReplayTTL) {
		t.Errorf("huge ttl: %v", err)
	}
}
