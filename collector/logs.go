package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// logFolders is where Claude Code keeps its logs, plus any the person named.
func logFolders(more []string) []string {
	var out []string
	if d := os.Getenv("CLAUDE_CONFIG_DIR"); d != "" {
		out = append(out, filepath.Join(d, "projects"))
	}
	home, _ := os.UserHomeDir()
	if name := os.Getenv("SUDO_USER"); name != "" && os.Getenv("SUDO_UID") != "0" { // started with sudo: the logs are yours, not root's
		if u, err := user.Lookup(name); err == nil {
			home = u.HomeDir
		}
	}
	if home != "" {
		out = append(out, filepath.Join(home, ".claude", "projects"), filepath.Join(home, ".config", "claude", "projects"))
	}
	return append(out, more...)
}

// addLogs copies what every session logged between from and to, subagents included. linux says one worked in Linux folders.
func addLogs(w *zip.Writer, folders []string, from, to time.Time) (calls, sessions int, linux bool, problems []string) {
	seen := map[string]bool{}
	ids := map[string]bool{}
	n := 0
	for _, dir := range folders {
		if real, err := filepath.EvalSymlinks(dir); err == nil {
			dir = real
		}
		var found []string
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					problems = append(problems, err.Error())
				}
				return nil
			}
			if d.Type().IsRegular() && strings.HasSuffix(p, ".jsonl") && !seen[p] {
				seen[p] = true
				if st, err := d.Info(); err == nil && !st.ModTime().Before(from) {
					found = append(found, p)
				}
			}
			return nil
		})
		sort.Strings(found)
		for _, p := range found {
			f, err := os.Open(p)
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			var buf bytes.Buffer
			c, err := trim(f, &buf, from, to, ids)
			f.Close()
			if err != nil {
				problems = append(problems, p+": "+err.Error())
			}
			if buf.Len() == 0 {
				continue
			}
			n++
			calls += c
			linux = linux || bytes.Contains(buf.Bytes(), []byte(`"cwd":"/`))
			// numbered, because the real names carry the path of your project
			if err := addBytes(w, fmt.Sprintf("agent-log-%d.jsonl", n), buf.Bytes()); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}
	return calls, len(ids), linux, problems
}

type message struct {
	ID      string          `json:"id,omitempty"`
	Role    string          `json:"role,omitempty"`
	Content json.RawMessage `json:"content,omitempty"`
}
type entry struct {
	Type          string          `json:"type"`
	Timestamp     string          `json:"timestamp"`
	SessionID     string          `json:"sessionId,omitempty"`
	UUID          string          `json:"uuid,omitempty"`
	AgentID       string          `json:"agentId,omitempty"`
	IsSidechain   bool            `json:"isSidechain,omitempty"`
	IsMeta        bool            `json:"isMeta,omitempty"`
	Version       string          `json:"version,omitempty"`
	Cwd           string          `json:"cwd,omitempty"`
	Message       *message        `json:"message,omitempty"`
	ToolUseResult json.RawMessage `json:"toolUseResult,omitempty"`
}

// trim keeps what strayagent reads and nothing else: the tool calls, when they finished and whether they failed, and the
// first 300 characters of each prompt. Tool output, replies, thinking and file contents stay behind.
func trim(in io.Reader, out io.Writer, from, to time.Time, ids map[string]bool) (calls int, err error) {
	r := bufio.NewReaderSize(in, 1<<20)
	for {
		line, e := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			var o entry
			if json.Unmarshal(line, &o) == nil && (o.Type == "assistant" || o.Type == "user") && o.Message != nil {
				if t, bad := time.Parse(time.RFC3339, o.Timestamp); bad == nil && !t.Before(from) && !t.After(to) {
					if c, keep := trimEntry(&o); keep {
						b, _ := json.Marshal(o)
						if _, err := out.Write(append(b, '\n')); err != nil {
							return calls, err
						}
						calls += c
						if o.SessionID != "" {
							ids[o.SessionID] = true
						}
					}
				}
			}
		}
		if e == io.EOF {
			return calls, nil
		}
		if e != nil {
			return calls, e
		}
	}
}

func trimEntry(o *entry) (calls int, keep bool) {
	var back struct {
		Task string `json:"backgroundTaskId"`
	}
	if json.Unmarshal(o.ToolUseResult, &back); back.Task != "" {
		o.ToolUseResult, _ = json.Marshal(map[string]string{"backgroundTaskId": back.Task})
	} else {
		o.ToolUseResult = nil
	}
	var said string
	if json.Unmarshal(o.Message.Content, &said) == nil {
		if o.Type != "user" {
			return 0, false
		}
		switch {
		case strings.HasPrefix(said, "<bash-input>"): // a command you ran yourself with !
			calls = 1
		case strings.HasPrefix(said, "<bash-stdout>"), strings.HasPrefix(said, "<bash-stderr>"):
			said = said[:len("<bash-stdout>")]
		case strings.HasPrefix(strings.TrimSpace(said), "<"):
			return 0, false
		default:
			said = short(said)
		}
		o.Message.Content, _ = json.Marshal(said)
		return calls, true
	}
	var parts []map[string]json.RawMessage
	if json.Unmarshal(o.Message.Content, &parts) != nil {
		return 0, false
	}
	kept := []map[string]any{}
	for _, p := range parts {
		var kind string
		json.Unmarshal(p["type"], &kind)
		switch kind {
		case "tool_use", "server_tool_use":
			var name string
			json.Unmarshal(p["name"], &name)
			kept = append(kept, map[string]any{"type": kind, "id": p["id"], "name": name, "input": trimInput(name, p["input"])})
			calls++
		case "tool_result":
			k := map[string]any{"type": kind, "tool_use_id": p["tool_use_id"]}
			if string(p["is_error"]) == "true" {
				k["is_error"] = true
			}
			kept = append(kept, k)
		case "text":
			var text string
			json.Unmarshal(p["text"], &text)
			if o.Type == "user" && !strings.HasPrefix(strings.TrimSpace(text), "<") {
				kept = append(kept, map[string]any{"type": kind, "text": short(text)})
			}
		}
	}
	if len(kept) == 0 {
		return 0, false
	}
	o.Message.Content, _ = json.Marshal(kept)
	return calls, true
}

func short(s string) string {
	if r := []rune(s); len(r) > 300 {
		return string(r[:300])
	}
	return s
}

var address = regexp.MustCompile(`(?i)\b((?:https?|wss?|ftp|ssh|git|sftp|rsync|postgres(?:ql)?|mysql|redis|mongodb(?:\+srv)?|amqps?)://)(?:[^\s/@'"<>|)\]}]*@)?(\[[0-9a-f:]+\]|[a-z0-9][a-z0-9._-]*)(:\d+)?`)

// What the page reads as it stands. A connected tool's own "description" or "query" can be a message or a search in
// your mail, so those two only count for the agent's built-in tools.
var (
	asIs      = regexp.MustCompile(`(?i)^(command|cmd|url|uri|(file_?|notebook_?)?path|file_?name|source|destination)$`)
	asIsOwn   = regexp.MustCompile(`^(description|query|pattern)$`)
	neverKept = regexp.MustCompile(`^(old_string|prompt)$`)
	onePath   = regexp.MustCompile(`(?i)^(~|\.{1,2})?[/\\]\S+$|^[a-z]:[/\\]\S+$|^[a-z][a-z+]*://\S+$`)
)

// trimInput keeps the parts of a tool's input that say where it went and which files it named. Any other text can be a
// file's contents or a message, so only the web addresses in it stay.
func trimInput(tool string, raw json.RawMessage) any {
	var in map[string]any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&in) != nil {
		return map[string]any{}
	}
	own := !strings.HasPrefix(tool, "mcp__")
	if out, ok := trimValue("", in, own).(map[string]any); ok {
		return out
	}
	return map[string]any{}
}

// trimValue returns nil when nothing is left.
func trimValue(key string, v any, own bool) any {
	switch v := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, x := range v {
			if neverKept.MatchString(k) {
				continue
			}
			if x = trimValue(k, x, own); x != nil {
				out[k] = x
			}
		}
		if len(out) > 0 {
			return out
		}
	case []any:
		var out []any
		for _, x := range v {
			if x = trimValue(key, x, own); x != nil {
				out = append(out, x)
			}
		}
		if len(out) > 0 {
			return out
		}
	case string:
		command := strings.EqualFold(key, "command") || strings.EqualFold(key, "cmd")
		oneLine := len(v) <= 1000 && !strings.ContainsAny(v, "\r\n")
		if command || own && asIsOwn.MatchString(key) || oneLine && asIs.MatchString(key) || len(v) <= 300 && onePath.MatchString(v) {
			return v
		}
		if a := addresses(v); a != "" {
			return a
		}
	default:
		return v // a number, true or false
	}
	return nil
}

func addresses(s string) string {
	var out []string
	seen := map[string]bool{}
	for _, m := range address.FindAllStringSubmatch(s, -1) {
		if a := m[1] + m[2] + m[3]; !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return strings.Join(out, "\n")
}
