package db

import (
	"encoding/json"

	"github.com/sebastian93921/artifex/secretredact"
)

func scrubText(s string) string { return secretredact.ScrubString(s) }

func scrubJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return raw
	}
	return json.RawMessage(secretredact.ScrubJSON([]byte(raw)))
}

func scrubActivity(a Activity) Activity {
	a.Worker = scrubText(a.Worker)
	a.Kind = scrubText(a.Kind)
	a.Tool = scrubText(a.Tool)
	a.ToolUseID = scrubText(a.ToolUseID)
	a.Summary = scrubText(a.Summary)
	a.Detail = scrubText(a.Detail)
	a.Metadata = scrubJSON(a.Metadata)
	return a
}
