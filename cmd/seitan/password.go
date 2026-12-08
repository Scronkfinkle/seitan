package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// closePasswordEnv supplies the close password non-interactively. There is
// deliberately no flag for the value itself: it would end up in shell history
// and in `ps` output.
const closePasswordEnv = "SEITAN_CLOSE_PASSWORD"

var errNoTTY = errors.New("no terminal to ask for it on; set " + closePasswordEnv)

// closePassword returns $SEITAN_CLOSE_PASSWORD if set, and otherwise asks on
// the controlling terminal with echo off (twice if confirm).
//
// Echo is switched off with stty(1) on /dev/tty rather than through
// golang.org/x/term, to avoid a dependency for one prompt. Where neither
// exists (Windows), the environment variable is the way in.
func closePassword(ctx context.Context, confirm bool) (string, error) {
	if pw := os.Getenv(closePasswordEnv); pw != "" {
		return pw, nil
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return "", errNoTTY
	}
	defer tty.Close()
	rd := bufio.NewReader(tty)
	pw, err := readHidden(ctx, tty, rd, "Close password: ")
	if err != nil {
		return "", err
	}
	if pw == "" {
		return "", errors.New("empty close password")
	}
	if confirm {
		again, err := readHidden(ctx, tty, rd, "Repeat close password: ")
		if err != nil {
			return "", err
		}
		if again != pw {
			return "", errors.New("close passwords don't match")
		}
	}
	return pw, nil
}

func readHidden(ctx context.Context, tty *os.File, rd *bufio.Reader, prompt string) (string, error) {
	fmt.Fprint(tty, prompt)
	if err := stty(tty, "-echo"); err != nil {
		fmt.Fprintln(tty)
		return "", fmt.Errorf("can't turn off terminal echo (%v); set %s instead", err, closePasswordEnv)
	}
	defer func() {
		stty(tty, "echo")
		fmt.Fprintln(tty)
	}()
	type result struct {
		line string
		err  error
	}
	ch := make(chan result, 1)
	go func() {
		line, err := rd.ReadString('\n')
		ch <- result{line, err}
	}()
	// Ctrl-C is caught by main's signal context, not delivered as a kill, so
	// watch ctx to give up (and restore echo) instead of blocking on the read.
	select {
	case r := <-ch:
		if r.err != nil && r.line == "" {
			return "", r.err
		}
		return strings.TrimRight(r.line, "\r\n"), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

func stty(tty *os.File, arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = tty
	return cmd.Run()
}
