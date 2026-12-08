package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"time"

	"seitan.chat/internal/client"
	"seitan.chat/internal/protocol"
)

// cmdReplay publishes a read-only replay of a room, or with a subcommand
// shows or deletes one.
func cmdReplay(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("replay", flag.ExitOnError)
	r := roomFlag(fs)
	title := fs.String("title", "", "title shown on the replay page")
	ttlFlag := fs.String("ttl", "7d", `how long the replay stays up: a duration (12h), days (30d), or "never" if the relay allows it`)
	pos := parse(fs, args)
	if len(pos) > 0 {
		switch pos[0] {
		case "delete", "rm":
			if len(pos) != 2 {
				return errors.New("usage: seitan replay delete LINK|ID")
			}
			return replayDelete(ctx, pos[1])
		case "show":
			if len(pos) != 2 {
				return errors.New("usage: seitan replay show LINK")
			}
			return replayShow(ctx, pos[1])
		default:
			return fmt.Errorf("unknown replay subcommand %q (publish: seitan replay [-r A] [--title T] [--ttl 7d]; also show, delete)", pos[0])
		}
	}
	ttl, err := parseTTL(*ttlFlag)
	if err != nil {
		return err
	}
	st, m, err := load(*r)
	if err != nil {
		return err
	}
	rec, err := client.Dial(m).PublishReplay(ctx, *title, ttl)
	if err != nil {
		return err
	}
	rec.Room = m.Alias
	if err := st.AddReplay(rec); err != nil {
		return fmt.Errorf("published, but could not save the delete token: %w\n%s", err, rec.Link)
	}
	fmt.Fprintf(os.Stderr, "Published a read-only replay of %q (%d messages); it %s.\n"+
		"Anyone with the link can read it. It's a frozen snapshot: later messages aren't included.\n"+
		"Delete it with `seitan replay delete %s`.\n", m.Alias, rec.Messages, rec.Expiry(), rec.ID[:8])
	fmt.Println(rec.Link)
	return nil
}

func replayDelete(ctx context.Context, linkOrID string) error {
	st, err := client.LoadState()
	if err != nil {
		return err
	}
	rec, err := st.FindReplay(linkOrID)
	if err != nil {
		return err
	}
	err = client.DeleteReplay(ctx, http.DefaultClient, rec.Server, rec.ID, rec.DeleteToken)
	if errors.Is(err, protocol.ErrReplayNotFound) {
		fmt.Fprintln(os.Stderr, "That replay was already gone (expired or deleted); forgetting it.")
	} else if err != nil {
		return err
	} else {
		fmt.Fprintf(os.Stderr, "Deleted replay %s (%s).\n", shortID(rec.ID), titleOr(rec.Title))
	}
	return st.ForgetReplay(rec.ID)
}

func replayShow(ctx context.Context, link string) error {
	snap, resp, err := client.FetchReplay(ctx, http.DefaultClient, link)
	if err != nil {
		return err
	}
	title := ""
	if snap.Title != nil {
		title = *snap.Title
	}
	exp := "never expires"
	if !resp.NeverExpires {
		exp = client.Expiry(resp.ExpiresAt)
	}
	fmt.Fprintf(os.Stderr, "Replay %q, published %s, %s; read-only.\n\n", titleOr(title), snap.PublishedAt.Local().Format(time.DateTime), exp)
	msgs := make([]client.Message, 0, len(snap.Messages))
	for _, m := range snap.Messages {
		msgs = append(msgs, client.Message{Seq: m.Seq, From: m.From, Body: m.Body, At: m.At, Tag: m.Tag})
	}
	fmt.Print(client.Format("replay", msgs))
	return nil
}

func cmdReplays(ctx context.Context, args []string) error {
	st, err := client.LoadState()
	if err != nil {
		return err
	}
	if len(st.Replays) == 0 {
		fmt.Fprintln(os.Stderr, "No replays published from here. Publish one with `seitan replay`.")
		return nil
	}
	for _, r := range st.Replays {
		fmt.Printf("%s  %-28.28s from %-12s %3d msgs  %s\n    %s\n", shortID(r.ID), titleOr(r.Title), r.Room, r.Messages, r.Expiry(), r.Link)
	}
	return nil
}

func titleOr(t string) string {
	if t == "" {
		return "untitled"
	}
	return t
}
