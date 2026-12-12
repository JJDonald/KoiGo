package miaospeed

import (
	"errors"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

var urlUserInfoPattern = regexp.MustCompile(`(?i)\b((?:https?|wss?|socks5h?)://)([^/\s@]+)@`)

// Redactor scrubs sensitive tokens, build token segments, and proxy credentials from logs and error messages.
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

// NewRedactorForEndpoint builds a Redactor covering token, build token (full and per-segment), and proxy userinfo.
func NewRedactorForEndpoint(token, buildToken, proxyURL string) *Redactor {
	secrets := []string{token, buildToken}
	if bt := strings.TrimSpace(buildToken); bt != "" {
		for _, seg := range strings.Split(bt, "|") {
			seg = strings.TrimSpace(seg)
			if len(seg) >= 3 {
				secrets = append(secrets, seg)
			}
		}
	}
	if pu := strings.TrimSpace(proxyURL); pu != "" {
		if parsed, err := url.Parse(pu); err == nil && parsed.User != nil {
			if user := parsed.User.Username(); user != "" {
				secrets = append(secrets, user)
			}
			if pass, ok := parsed.User.Password(); ok && pass != "" {
				secrets = append(secrets, pass)
			}
		}
	}
	return NewRedactor(secrets...)
}

// RedactString masks URL userinfo and all registered secrets in s.
func (r *Redactor) RedactString(s string) string {
	out := urlUserInfoPattern.ReplaceAllString(s, `${1}***@`)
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

// RedactError returns an error with all sensitive strings scrubbed.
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

// RedactURL returns a safe printable form of rawURL with any userinfo stripped.
func RedactURL(rawURL string) string {
	if strings.TrimSpace(rawURL) == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return urlUserInfoPattern.ReplaceAllString(rawURL, `${1}***@`)
	}
	if u.User != nil {
		u.User = url.User("***")
	}
	return u.String()
}
