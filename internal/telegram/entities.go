package telegram

import (
	"math"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// CommandHead is the parsed structure of a leading Telegram/Koipy command token
// such as `/speed`, `/speed@mybot`, `/speed?d=8&s=east`, or `/speed@mybot?d=8`.
type CommandHead struct {
	RawHead            string
	Name               string
	NormName           string
	TargetBot          string
	HasTargetBot       bool
	QuerySuffix        string
	HasQuery           bool
	HasTargetWithQuery bool
}

// CommandExtraction is the result of extracting a leading Telegram bot command
// from message text and optional UTF-16 MessageEntity metadata.
type CommandExtraction struct {
	Head           CommandHead
	RawText        string
	EntityText     string
	HeadToken      string
	ArgsText       string
	PositionalArgs []string
	FromEntity     bool
}

// SliceUTF16 extracts the substring of text spanning [offset, offset+length) in
// UTF-16 code units, matching Telegram Bot API MessageEntity semantics.
// It returns ok=false if the range is out of bounds or splits a surrogate pair.
func SliceUTF16(text string, offset, length int) (string, bool) {
	startByte, endByte, ok := utf16RangeToByteRange(text, offset, length)
	if !ok {
		return "", false
	}
	return text[startByte:endByte], true
}

func utf16RangeToByteRange(text string, offset, length int) (int, int, bool) {
	if offset < 0 || length < 0 {
		return 0, 0, false
	}
	if offset > math.MaxInt-length {
		return 0, 0, false
	}
	targetEnd := offset + length

	var (
		utf16Pos   int
		bytePos    int
		startByte  int
		endByte    int
		foundStart bool
		foundEnd   bool
	)

	for bytePos < len(text) {
		if !foundStart && utf16Pos == offset {
			startByte = bytePos
			foundStart = true
		}
		if !foundEnd && utf16Pos == targetEnd {
			endByte = bytePos
			foundEnd = true
			break
		}
		if utf16Pos > targetEnd {
			return 0, 0, false
		}

		r, size := utf8.DecodeRuneInString(text[bytePos:])
		u16Len := utf16.RuneLen(r)
		if u16Len < 0 {
			u16Len = 1
		}
		bytePos += size
		utf16Pos += u16Len
	}

	if !foundStart && utf16Pos == offset {
		startByte = bytePos
		foundStart = true
	}
	if !foundEnd && utf16Pos == targetEnd {
		endByte = bytePos
		foundEnd = true
	}
	if !foundStart || !foundEnd || startByte > endByte {
		return 0, 0, false
	}
	return startByte, endByte, true
}

// ParseCommandHead parses a leading command head token into name, optional @targetBot,
// and optional ?query suffix. It splits on '?' before '@' so '@' inside query values
// is never mistaken for a bot mention, while preserving `@bot?query` via HasTargetWithQuery.
func ParseCommandHead(headToken string) CommandHead {
	out := CommandHead{
		RawHead: headToken,
	}
	body := headToken
	if strings.HasPrefix(body, "/") {
		body = body[1:]
	}

	cmdPart := body
	if qIdx := strings.IndexByte(body, '?'); qIdx >= 0 {
		cmdPart = body[:qIdx]
		out.QuerySuffix = body[qIdx:]
		out.HasQuery = true
	}

	if atIdx := strings.IndexByte(cmdPart, '@'); atIdx >= 0 {
		out.Name = cmdPart[:atIdx]
		out.TargetBot = cmdPart[atIdx+1:]
		out.HasTargetBot = true
	} else {
		out.Name = cmdPart
	}

	out.NormName = strings.ToLower(out.Name)
	out.HasTargetWithQuery = out.HasTargetBot && out.HasQuery
	return out
}

// ExtractLeadingCommand extracts a bot command strictly anchored at UTF-16 offset 0.
// Mid-message commands (e.g. "please run /speed") always return ok=false.
//
// When entities are present, it locates the `bot_command` entity at UTF-16 offset 0,
// slices it using UTF-16 code units, and extends the head token up to the first Unicode
// whitespace so Koipy `?query` suffixes (and `@bot?query` combinations for M09 rejection)
// remain intact alongside verbatim trailing positional arguments and URLs.
//
// When entities are empty, it falls back to a leading '/' at byte 0 up to the first
// Unicode whitespace.
func ExtractLeadingCommand(text string, entities []MessageEntity) (CommandExtraction, bool) {
	if text == "" {
		return CommandExtraction{}, false
	}

	if len(entities) > 0 {
		var (
			cmdEnt   MessageEntity
			foundEnt bool
		)
		for _, ent := range entities {
			if ent.Type == "bot_command" && ent.Offset == 0 && ent.Length > 0 {
				cmdEnt = ent
				foundEnt = true
				break
			}
		}
		if !foundEnt {
			return CommandExtraction{}, false
		}

		startByte, entityEndByte, ok := utf16RangeToByteRange(text, cmdEnt.Offset, cmdEnt.Length)
		if !ok || startByte != 0 || entityEndByte <= 0 {
			return CommandExtraction{}, false
		}
		entityText := text[:entityEndByte]
		if !strings.HasPrefix(entityText, "/") || strings.IndexFunc(entityText, unicode.IsSpace) >= 0 {
			return CommandExtraction{}, false
		}

		headEnd := len(text)
		if wsIdx := strings.IndexFunc(text[entityEndByte:], unicode.IsSpace); wsIdx >= 0 {
			headEnd = entityEndByte + wsIdx
		}
		headToken := text[:headEnd]
		head := ParseCommandHead(headToken)
		if head.Name == "" {
			return CommandExtraction{}, false
		}

		argsText := strings.TrimLeftFunc(text[headEnd:], unicode.IsSpace)
		return CommandExtraction{
			Head:           head,
			RawText:        text,
			EntityText:     entityText,
			HeadToken:      headToken,
			ArgsText:       argsText,
			PositionalArgs: strings.Fields(argsText),
			FromEntity:     true,
		}, true
	}

	// Fallback when entities are omitted/empty: require '/' strictly at offset 0.
	if !strings.HasPrefix(text, "/") {
		return CommandExtraction{}, false
	}
	headEnd := strings.IndexFunc(text, unicode.IsSpace)
	if headEnd < 0 {
		headEnd = len(text)
	}
	headToken := text[:headEnd]
	head := ParseCommandHead(headToken)
	if head.Name == "" {
		return CommandExtraction{}, false
	}
	argsText := strings.TrimLeftFunc(text[headEnd:], unicode.IsSpace)
	return CommandExtraction{
		Head:           head,
		RawText:        text,
		EntityText:     headToken,
		HeadToken:      headToken,
		ArgsText:       argsText,
		PositionalArgs: strings.Fields(argsText),
		FromEntity:     false,
	}, true
}

// ExtractReplyURLs extracts candidate URLs from a reply message's text and entities
// strictly in memory (metadata-only, never making any network request).
// It prefers UTF-16 `url` (and `text_link`) entities when present and falls back to
// whitespace token scanning for http:// and https:// URLs when no URL entities exist.
func ExtractReplyURLs(text string, entities []MessageEntity) []string {
	var (
		urls []string
		seen = make(map[string]struct{})
	)
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if _, dup := seen[raw]; dup {
			return
		}
		seen[raw] = struct{}{}
		urls = append(urls, raw)
	}

	for _, ent := range entities {
		switch ent.Type {
		case "url":
			if s, ok := SliceUTF16(text, ent.Offset, ent.Length); ok {
				add(s)
			}
		case "text_link":
			if ent.URL != "" {
				add(ent.URL)
			}
		}
	}
	if len(urls) > 0 || text == "" {
		return urls
	}

	for _, tok := range strings.Fields(text) {
		cleaned := strings.TrimLeft(tok, "([<\"'`（【《“")
		cleaned = strings.TrimRight(cleaned, ")]>\"'`,.;）】》”。，；")
		if isHTTPOrHTTPSURL(cleaned) {
			add(cleaned)
		}
	}
	return urls
}

func isHTTPOrHTTPSURL(raw string) bool {
	lower := strings.ToLower(raw)
	if !strings.HasPrefix(lower, "https://") && !strings.HasPrefix(lower, "http://") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	return true
}
