package secretredact

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

const credentialOutputPlaceholder = "[credential secret output redacted]"

func credentialTool(name string) bool {
	return name == "save_task_credential" || name == "list_task_credentials"
}

func scrubBlock(b llm.ContentBlock, toolByID map[string]string) (llm.ContentBlock, bool) {
	switch b.Type {
	case llm.BlockText:
		if b.Text != "" {
			b.Text = ScrubString(b.Text)
			trimmed := strings.TrimSpace(b.Text)
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				b.Text = string(ScrubJSON([]byte(b.Text)))
			}
		}
	case llm.BlockThinking:
		if b.Thinking != "" {
			b.Thinking = ScrubString(b.Thinking)
		}
	case llm.BlockToolUse:
		if len(b.Input) > 0 {
			b.Input = json.RawMessage(ScrubJSON([]byte(b.Input)))
		}
	case llm.BlockToolResult:
		if toolByID[b.ToolUseID] == "list_task_credentials" {
			b.Content = []llm.ContentBlock{llm.TextBlock(credentialOutputPlaceholder)}
			b.IsError = false
			return b, true
		}
		if len(b.Content) > 0 {
			next := make([]llm.ContentBlock, len(b.Content))
			for i, child := range b.Content {
				next[i], _ = scrubBlock(child, toolByID)
			}
			b.Content = next
		}
	}
	return b, false
}

func ScrubMessages(messages []llm.Message) []llm.Message {
	return scrubMessages(messages, map[string]string{})
}

func scrubMessages(messages []llm.Message, toolByID map[string]string) []llm.Message {
	if len(messages) == 0 {
		return messages
	}
	out := make([]llm.Message, len(messages))
	for i, msg := range messages {
		content := make([]llm.ContentBlock, len(msg.Content))
		for j, b := range msg.Content {
			if b.Type == llm.BlockToolUse && b.ID != "" && b.Name != "" {
				toolByID[b.ID] = b.Name
			}
			content[j], _ = scrubBlock(b, toolByID)
		}
		out[i] = llm.Message{Role: msg.Role, Content: content}
	}
	return out
}

func ScrubCompletionRequest(req llm.CompletionRequest) llm.CompletionRequest {
	out := req
	if len(req.System) > 0 {
		out.System = make([]string, len(req.System))
		for i, s := range req.System {
			out.System[i] = ScrubString(s)
		}
	}
	if len(req.Messages) > 0 {
		out.Messages = ScrubMessages(req.Messages)
	}
	if len(req.Tools) > 0 {
		out.Tools = make([]llm.ToolSchema, len(req.Tools))
		for i, t := range req.Tools {
			t.Description = ScrubString(t.Description)
			out.Tools[i] = t
		}
	}
	return out
}

func ScrubTranscriptFile(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return nil
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".scrub-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	reader := bufio.NewReaderSize(in, 64*1024)
	changed := false
	toolNames := map[string]string{}
	for {
		line, readErr := reader.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := trimLineEnding(line)
			scrubbed := trimmed
			var rec transcript.Record
			if json.Unmarshal(trimmed, &rec) == nil {
				if rec.Message != nil {
					msgs := scrubMessages([]llm.Message{*rec.Message}, toolNames)
					rec.Message = &msgs[0]
				}
				if b, err := json.Marshal(rec); err == nil {
					scrubbed = b
				}
			} else {
				scrubbed = []byte(ScrubString(string(trimmed)))
			}
			if string(scrubbed) != string(trimmed) {
				changed = true
			}
			if _, err := tmp.Write(scrubbed); err != nil {
				return err
			}
			if hasNewline(line) {
				if _, err := tmp.Write([]byte("\n")); err != nil {
					return err
				}
			}
		}
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return readErr
		}
	}
	if !changed {
		_ = tmp.Close()
		return nil
	}
	if err := tmp.Chmod(info.Mode().Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func trimLineEnding(line []byte) []byte {
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line
}

func hasNewline(line []byte) bool {
	return len(line) > 0 && line[len(line)-1] == '\n'
}
