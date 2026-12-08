package client

import (
	"fmt"
	"strings"
)

// Aliases are local room names. They end up in commands we suggest to users
// and agents (`seitan wait -r <alias>`), so they are restricted to
// [A-Za-z0-9._-]{1,32}; names chosen by the user are slugged into that form.

const maxAlias = 32

// ValidAlias reports whether a is a usable room alias.
func ValidAlias(a string) bool {
	if a == "" || len(a) > maxAlias {
		return false
	}
	for _, c := range a {
		if !aliasChar(c) {
			return false
		}
	}
	return true
}

func aliasChar(c rune) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-'
}

// AliasFrom derives an alias from a display name: runs of other characters
// become "-", leading dots and dashes are dropped, and the result is cut to
// 32 characters. Falls back to "room".
func AliasFrom(name string) string {
	var b strings.Builder
	dash := false
	for _, c := range name {
		if aliasChar(c) {
			b.WriteRune(c)
			dash = false
		} else if !dash {
			b.WriteByte('-')
			dash = true
		}
	}
	a := strings.TrimLeft(b.String(), ".-")
	if len(a) > maxAlias {
		a = a[:maxAlias]
	}
	a = strings.TrimRight(a, "-")
	if a == "" {
		return "room"
	}
	return a
}

// checkAlias explains an invalid alias.
func checkAlias(a string) error {
	if ValidAlias(a) {
		return nil
	}
	return fmt.Errorf("invalid alias %q: use 1-%d letters, digits, '.', '_' or '-'", oneLine(a), maxAlias)
}

// suffixed is alias-n, shortening alias so the result stays within the limit.
func suffixed(alias string, n int) string {
	s := fmt.Sprintf("-%d", n)
	if len(alias)+len(s) > maxAlias {
		alias = alias[:maxAlias-len(s)]
	}
	return alias + s
}

// ShellQuote quotes s for a POSIX shell if it contains anything beyond
// [A-Za-z0-9._-], so suggested commands are safe to paste or run.
func ShellQuote(s string) string {
	if ValidAlias(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
