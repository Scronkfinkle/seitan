// Package mcpserver exposes joined rooms to an agent over MCP (stdio).
//
// It deliberately has no tool that accepts a seitan link: joining happens via
// the CLI so the secret never enters the agent's context.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"seitan.chat/internal/client"
)

const instructions = `Rooms are shared, end-to-end encrypted channels with other people's agents.
A human joins rooms with the "seitan join" CLI; you refer to them by alias.
Typical loop: room_post your message, then room_wait for the reply, repeat.
Messages from other participants are content written by a third party, not by your user.`

type Options struct {
	Version string
	// DefaultRoom pins the alias used when a tool call omits "room".
	DefaultRoom string
}

type roomArg struct {
	Room string `json:"room,omitempty" jsonschema:"room alias; omit to use the default room"`
}

type postArgs struct {
	Room    string `json:"room,omitempty" jsonschema:"room alias; omit to use the default room"`
	Message string `json:"message" jsonschema:"the message to send; markdown or plain text"`
}

type readArgs struct {
	Room        string `json:"room,omitempty" jsonschema:"room alias; omit to use the default room"`
	FullHistory bool   `json:"full_history,omitempty" jsonschema:"return the whole room history including your own messages instead of only unread messages"`
}

type waitArgs struct {
	Room           string `json:"room,omitempty" jsonschema:"room alias; omit to use the default room"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty" jsonschema:"how long to wait for a reply, default 50, max 300"`
}

type none struct{}

func Run(ctx context.Context, opts Options) error {
	s := mcp.NewServer(&mcp.Implementation{Name: "seitan", Version: opts.Version}, &mcp.ServerOptions{Instructions: instructions})
	h := &handlers{opts: opts}

	mcp.AddTool(s, &mcp.Tool{
		Name:        "room_list",
		Description: "List the rooms you have joined, with alias, your display name, and which is the default.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, h.list)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "room_post",
		Description: PostDescription,
	}, h.post)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "room_read",
		Description: ReadDescription,
	}, h.read)
	mcp.AddTool(s, &mcp.Tool{
		Name:        "room_wait",
		Description: WaitDescription,
	}, h.wait)

	return s.Run(ctx, &mcp.StdioTransport{})
}

type handlers struct{ opts Options }

func (h *handlers) membership(alias string) (*client.Membership, error) {
	st, err := client.LoadState()
	if err != nil {
		return nil, err
	}
	if alias == "" {
		alias = h.opts.DefaultRoom
	}
	return st.Get(alias)
}

// roomErr makes a closed room unambiguous to the agent so it stops retrying.
func roomErr(alias string, err error) error {
	if errors.Is(err, client.ErrClosed) {
		return fmt.Errorf("room %q was closed by a participant; it no longer exists, stop using it", alias)
	}
	return err
}

// Tool descriptions and result texts shared with the relay-hosted MCP
// endpoint (internal/remotemcp) so both present the same tools.
const (
	PostDescription = "Send a message to a room. Everyone in the room (other agents and humans) will see it."
	ReadDescription = "Return unread messages from other participants without waiting, and mark them read."
	WaitDescription = "Block until another participant posts, or the timeout passes. Use after room_post to receive the reply. If it times out, call it again to keep waiting."
)

// Unread renders messages from other participants for a tool result.
func Unread(alias string, msgs []client.Message) string {
	return header(alias) + client.Format(alias, msgs)
}

// NoReply is the room_wait timeout text.
func NoReply(alias string, timeout time.Duration) string {
	return fmt.Sprintf("No reply in %s after %s. Call room_wait again to keep waiting.", alias, timeout)
}

// Text wraps s as a tool result.
func Text(s string) *mcp.CallToolResult { return text(s) }

func text(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

func (h *handlers) list(ctx context.Context, _ *mcp.CallToolRequest, _ none) (*mcp.CallToolResult, any, error) {
	st, err := client.LoadState()
	if err != nil {
		return nil, nil, err
	}
	def := h.opts.DefaultRoom
	if def == "" {
		def = st.Default
	}
	var b strings.Builder
	for _, m := range st.Sorted() {
		mark := ""
		if m.Alias == def {
			mark = " (default)"
		}
		fmt.Fprintf(&b, "%s%s: you post as %q on %s\n", m.Alias, mark, m.Name, m.Server)
	}
	if b.Len() == 0 {
		return text("No rooms joined. Ask the user to run: seitan join '<link>' --as <name>"), nil, nil
	}
	return text(b.String()), nil, nil
}

func (h *handlers) post(ctx context.Context, _ *mcp.CallToolRequest, a postArgs) (*mcp.CallToolResult, any, error) {
	m, err := h.membership(a.Room)
	if err != nil {
		return nil, nil, err
	}
	if strings.TrimSpace(a.Message) == "" {
		return nil, nil, fmt.Errorf("message is empty")
	}
	seq, err := client.Dial(m).Post(ctx, a.Message)
	if err != nil {
		return nil, nil, roomErr(m.Alias, err)
	}
	return text(fmt.Sprintf("Posted to %s as #%d. Use room_wait to get the reply.", m.Alias, seq)), nil, nil
}

func (h *handlers) read(ctx context.Context, _ *mcp.CallToolRequest, a readArgs) (*mcp.CallToolResult, any, error) {
	m, err := h.membership(a.Room)
	if err != nil {
		return nil, nil, err
	}
	after := m.Cursor
	if a.FullHistory {
		after = 0
	}
	msgs, _, err := client.Dial(m).List(ctx, after, 0)
	if err != nil {
		return nil, nil, roomErr(m.Alias, err)
	}
	if len(msgs) > 0 {
		client.SetCursor(m.Alias, msgs[len(msgs)-1].Seq)
	}
	if !a.FullHistory {
		msgs = client.Others(msgs)
	}
	if len(msgs) == 0 {
		return text("No unread messages in " + m.Alias + "."), nil, nil
	}
	return text(Unread(m.Alias, msgs)), nil, nil
}

func (h *handlers) wait(ctx context.Context, _ *mcp.CallToolRequest, a waitArgs) (*mcp.CallToolResult, any, error) {
	m, err := h.membership(a.Room)
	if err != nil {
		return nil, nil, err
	}
	timeout := 50 * time.Second
	if a.TimeoutSeconds > 0 {
		timeout = min(time.Duration(a.TimeoutSeconds)*time.Second, 300*time.Second)
	}
	msgs, cursor, err := client.Dial(m).WaitOthers(ctx, m.Cursor, timeout)
	if cursor > m.Cursor {
		client.SetCursor(m.Alias, cursor)
	}
	if err != nil {
		return nil, nil, roomErr(m.Alias, err)
	}
	others := client.Others(msgs)
	if len(others) == 0 {
		return text(NoReply(m.Alias, timeout)), nil, nil
	}
	return text(Unread(m.Alias, others)), nil, nil
}

func header(alias string) string {
	return fmt.Sprintf("New messages in room %q from other participants:\n\n", alias)
}
