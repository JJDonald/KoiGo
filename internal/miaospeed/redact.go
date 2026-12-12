package miaospeed

import (
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var (
	urlTokenPattern    = regexp.MustCompile(`(?i)\b(?:https?|wss?|socks5h?)://[^\s"'<>]+`)
	urlUserInfoPattern = regexp.MustCompile(`(?i)\b((?:https?|wss?|socks5h?)://)([^/\s@]+)@`)
)

// Redactor scrubs sensitive tokens, build token segments, and URL credentials from free-text logs and error messages.
// It must NEVER be applied to serialized JSON output; apply only to free-text error/warning strings before marshaling.
type Redactor struct {
	secrets []string
}

// NewRedactor creates a Redactor from explicit secrets (empty strings are ignored; longer secrets replaced first).
func NewRedactor(secrets ...string) *Redactor {
	seen := make(map[string]struct{}, len(secrets))
	uniq := make([]string, 0, len(secrets))
	for _, s := range secrets {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		uniq = append(uniq, s)
	}
	sort.Slice(uniq, func(i, j int) bool {
		return len(uniq[i]) > len(uniq[j])
	})
	return &Redactor{secrets: uniq}
}

// NewRedactorForEndpoint builds a Redactor covering backend token, build token (full and per-segment),
// proxy password/userinfo, and any explicit query credentials embedded in rawEndpointURL.
func NewRedactorForEndpoint(token, buildToken, proxyURL string, extraRawURLs ...string) *Redactor {
	secrets := []string{token, buildToken}
	if bt := strings.TrimSpace(buildToken); bt != "" {
		for _, seg := range strings.Split(bt, "|") {
			seg = strings.TrimSpace(seg)
			if len(seg) >= 3 {
				secrets = append(secrets, seg)
			}
		}
	}
	for _, rawU := range append([]string{proxyURL}, extraRawURLs...) {
		trimmed := strings.TrimSpace(rawU)
		if trimmed == "" {
			continue
		}
		// Extract query/fragment secrets even when rawU lacks a scheme or fails url.Parse (e.g. %zz).
		if qIdx := strings.IndexByte(trimmed, '?'); qIdx >= 0 {
			qPart := trimmed[qIdx+1:]
			if fIdx := strings.IndexByte(qPart, '#'); fIdx >= 0 {
				if frag := strings.TrimSpace(qPart[fIdx+1:]); len(frag) >= 3 {
					secrets = append(secrets, frag)
				}
				qPart = qPart[:fIdx]
			}
			if len(qPart) >= 3 {
				secrets = append(secrets, qPart)
			}
			for _, pair := range strings.Split(qPart, "&") {
				if eq := strings.IndexByte(pair, '='); eq >= 0 {
					if val := strings.TrimSpace(pair[eq+1:]); len(val) >= 3 {
						secrets = append(secrets, val)
					}
				} else if len(pair) >= 3 {
					secrets = append(secrets, pair)
				}
			}
		} else if fIdx := strings.IndexByte(trimmed, '#'); fIdx >= 0 {
			if frag := strings.TrimSpace(trimmed[fIdx+1:]); len(frag) >= 3 {
				secrets = append(secrets, frag)
			}
		}

		u, err := url.Parse(trimmed)
		if err != nil || u.Scheme == "" {
			continue
		}
		if u.User != nil {
			if pass, ok := u.User.Password(); ok && pass != "" {
				secrets = append(secrets, pass)
			}
			if user := u.User.Username(); user != "" {
				secrets = append(secrets, u.User.String()+"@")
			}
		}
		if u.RawQuery != "" {
			secrets = append(secrets, u.RawQuery)
			for _, vals := range u.Query() {
				for _, v := range vals {
					if len(v) >= 3 {
						secrets = append(secrets, v)
					}
				}
			}
		}
	}
	return NewRedactor(secrets...)
}

// RedactString strips URL credentials/query/fragments and masks registered secrets in free-text strings.
func (r *Redactor) RedactString(s string) string {
	out := urlTokenPattern.ReplaceAllStringFunc(s, func(match string) string {
		// Preserve trailing punctuation commonly attached to URLs inside error sentences.
		trimmed := strings.TrimRight(match, ",.;:)]}")
		suffix := match[len(trimmed):]
		return RedactURL(trimmed) + suffix
	})
	out = urlUserInfoPattern.ReplaceAllString(out, `${1}`)
	if r == nil {
		return out
	}
	for _, sec := range r.secrets {
		if sec == "" {
			continue
		}
		out = strings.ReplaceAll(out, sec, "[REDACTED]")
	}
	return out
}

// RedactError returns an error with sensitive URL parts and secrets scrubbed from its message.
func (r *Redactor) RedactError(err error) error {
	if err == nil {
		return nil
	}
	redacted := r.RedactString(err.Error())
	if redacted == err.Error() {
		return err
	}
	return errors.New(redacted)
}

// RedactURL returns a safe public representation of rawURL with userinfo, query string, and fragment stripped.
// Non-URL symbolic values such as "DYNAMIC:INTL" are returned unchanged.
func RedactURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || !strings.Contains(trimmed, "://") {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme == "" || u.Host == "" {
		// Best-effort strip query, fragment, and userinfo on malformed URLs.
		cleaned := trimmed
		if idx := strings.IndexAny(cleaned, "?#"); idx >= 0 {
			cleaned = cleaned[:idx]
		}
		cleaned = urlUserInfoPattern.ReplaceAllString(cleaned, `${1}`)
		return cleaned
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}
