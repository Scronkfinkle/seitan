package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestStatsCounts(t *testing.T) {
	s := NewStore(DefaultLimits)
	advance := clock(s)
	busy, busyTok, _, err := newRoom(t, s, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := newRoom(t, s, time.Hour); err != nil { // stays empty
		t.Fatal(err)
	}
	gone, goneTok, _, err := newRoom(t, s, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := newRoom(t, s, time.Minute); err != nil { // expires
		t.Fatal(err)
	}
	for range 3 {
		if _, err := s.Post(busy, busyTok, "abcd"); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Delete(gone, goneTok, ""); err != nil {
		t.Fatal(err)
	}
	advance(2 * time.Minute)

	var st Stats
	s.fillStats(&st)
	want := Stats{
		Rooms: 2, ActiveRooms: 1, EmptyRooms: 1, ClosedRooms: 1, Messages: 3, Bytes: 12,
		RoomsCreated: 4, RoomsClosed: 1, RoomsExpired: 1, MessagesPosted: 3, BytesPosted: 12,
	}
	if st != want {
		t.Fatalf("stats:\n got %+v\nwant %+v", st, want)
	}

	advance(ActiveWindow)
	st = Stats{}
	s.fillStats(&st)
	if st.ActiveRooms != 0 || st.Rooms != 2 {
		t.Fatalf("after quiet window: %+v", st)
	}
}

func TestStatsHandler(t *testing.T) {
	srv, err := New(Options{Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.StatsHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
	var st Stats
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil || rec.Code != 200 || st.Version != "test" {
		t.Fatalf("code %d, err %v, body %s", rec.Code, err, rec.Body)
	}
	// Never reachable on the public mux.
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/stats", nil))
	if rec.Code == 200 && json.Valid(rec.Body.Bytes()) {
		t.Fatalf("public /stats answered: %s", rec.Body)
	}
}
