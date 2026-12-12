package migrate

import (
	"strings"
)

// Options configures a strictly offline, read-only Koipy compatibility preflight check.
type Options struct {
	ConfigPath    string
	ResourcesRoot string
}

// Check executes the read-only Koipy configuration preflight check (M01-M05)
// without writing files, opening databases, touching network/env, or running scripts.
func Check(opts Options) (report Report, exitCode int) {
	col := NewCollector()

	defer func() {
		if r := recover(); r != nil {
			// Never echo panic payloads in case they contain raw config values.
			safeCol := NewCollector()
			safeCol.Add("internal_panic", SeverityError, "cli", "$",
				"预检过程发生内部异常（细节已脱敏）")
			report, exitCode = NewErrorReport(safeCol)
		}
	}()

	if strings.TrimSpace(opts.ConfigPath) == "" {
		col.Add("cli_config_required", SeverityError, "cli", "--config",
			"缺少必填参数 --config")
		return NewErrorReport(col)
	}

	root, ok := LoadYAMLRoot(opts.ConfigPath, col)
	if !ok {
		return NewErrorReport(col)
	}

	doc := ParseKoipyDoc(root, col)

	counts := Counts{
		Admins:   len(doc.Admins),
		Users:    len(doc.Users),
		Rules:    len(doc.Rules),
		Commands: len(doc.Bot.Commands),
		Backends: len(doc.SlaveConfig.Slaves),
		Scripts:  len(doc.ScriptConfig.Scripts),
	}
	for _, u := range doc.UnknownFields {
		counts.UnknownFields++
		if u.Security {
			counts.UnknownSecurityFields++
		}
	}

	// Hooks for M02-M05 analysis phases.
	m02Res := analyzeM02(doc, &counts, col)
	m03Res := analyzeM03(doc, m02Res, &counts, col)
	m04Res := analyzeM04(doc, opts.ResourcesRoot, m02Res, m03Res, &counts, col)
	previews := buildM05Previews(doc, m02Res, m03Res, m04Res, &counts, col)

	// Update section disposition if any blocking finding occurred within a section's scope.
	sections := updateSectionDispositions(doc.Sections, col)

	return FinalizeReport(sections, counts, col, previews)
}

func updateSectionDispositions(sections []SectionSummary, col *Collector) []SectionSummary {
	out := make([]SectionSummary, len(sections))
	copy(out, sections)

	blockedPrefixes := make(map[string]bool)
	for _, f := range col.Findings() {
		if f.Severity != SeverityBlocker && f.Severity != SeverityError {
			continue
		}
		top := f.Path
		if idx := strings.IndexAny(top, ".["); idx > 0 {
			top = top[:idx]
		}
		blockedPrefixes[top] = true
	}

	for i := range out {
		if out[i].Present && blockedPrefixes[out[i].Name] && out[i].Disposition != DispositionIgnored {
			out[i].Disposition = DispositionBlocked
		}
	}
	return out
}

// Placeholder analysis types populated progressively in M02-M05.
type m02Result struct{}
type m03Result struct{}
type m04Result struct{}

func analyzeM02(doc *KoipyDoc, counts *Counts, col *Collector) *m02Result {
	return &m02Result{}
}

func analyzeM03(doc *KoipyDoc, m02 *m02Result, counts *Counts, col *Collector) *m03Result {
	return &m03Result{}
}

func analyzeM04(doc *KoipyDoc, resourcesRoot string, m02 *m02Result, m03 *m03Result, counts *Counts, col *Collector) *m04Result {
	return &m04Result{}
}

func buildM05Previews(doc *KoipyDoc, m02 *m02Result, m03 *m03Result, m04 *m04Result, counts *Counts, col *Collector) []CommandPreview {
	return []CommandPreview{}
}
