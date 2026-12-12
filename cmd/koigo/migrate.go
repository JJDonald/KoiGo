package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/JJDonald/KoiGo/internal/migrate"
)

func migrateCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printMigrateUsage(stderr)
		return migrate.ExitError
	}

	switch args[0] {
	case "check":
		return migrateCheckCommand(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printMigrateUsage(stdout)
		return migrate.ExitOK
	default:
		fmt.Fprintln(stderr, "migrate: unknown subcommand (expected 'check')")
		printMigrateUsage(stderr)
		return migrate.ExitError
	}
}

func printMigrateUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  koigo migrate check --config <koipy.yaml> [--resources <root>] [--format text|json]

Read-only offline compatibility preflight for legacy Koipy config.yaml.
Exit codes:
  0  Analysis completed with no blockers (warnings/info allowed; NOT production approval)
  1  Unreadable input, YAML parse error, duplicate mapping key, or invalid CLI usage
  2  Analysis completed with one or more blocking findings`)
}

// migrateCheckCommand parses flags manually so raw flag values (e.g. sensitive paths or bogus args)
// are never echoed by Go's flag package, and `--format json` always yields a single sanitized JSON
// document on stdout even on usage/input errors.
func migrateCheckCommand(args []string, stdout, stderr io.Writer) int {
	var (
		configPath    string
		resourcesRoot string
		format        = "text"
		formatSeen    bool
		showHelp      bool
		usageErrCode  string
		usageErrMsg   string
	)

	// Pre-scan --format so error reporting honors JSON mode when requested.
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--format" || a == "-format" {
			if i+1 < len(args) {
				v := strings.ToLower(strings.TrimSpace(args[i+1]))
				if v == "json" || v == "text" {
					format = v
				}
			}
		} else if strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "-format=") {
			eq := strings.IndexByte(a, '=')
			v := strings.ToLower(strings.TrimSpace(a[eq+1:]))
			if v == "json" || v == "text" {
				format = v
			}
		}
	}

	setUsageErr := func(code, msg string) {
		if usageErrCode == "" {
			usageErrCode = code
			usageErrMsg = msg
		}
	}

	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help" || a == "help":
			showHelp = true
		case a == "--config" || a == "-config":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--config 缺少参数值")
			} else {
				i++
				configPath = args[i]
			}
		case strings.HasPrefix(a, "--config="):
			configPath = strings.TrimPrefix(a, "--config=")
		case strings.HasPrefix(a, "-config="):
			configPath = strings.TrimPrefix(a, "-config=")
		case a == "--resources" || a == "-resources":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--resources 缺少参数值")
			} else {
				i++
				resourcesRoot = args[i]
			}
		case strings.HasPrefix(a, "--resources="):
			resourcesRoot = strings.TrimPrefix(a, "--resources=")
		case strings.HasPrefix(a, "-resources="):
			resourcesRoot = strings.TrimPrefix(a, "-resources=")
		case a == "--format" || a == "-format":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--format 缺少参数值（仅支持 text 或 json）")
			} else {
				i++
				v := strings.ToLower(strings.TrimSpace(args[i]))
				formatSeen = true
				if v != "text" && v != "json" {
					setUsageErr("cli_invalid_format", "--format 仅支持 text 或 json")
				} else {
					format = v
				}
			}
		case strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "-format="):
			eq := strings.IndexByte(a, '=')
			v := strings.ToLower(strings.TrimSpace(a[eq+1:]))
			formatSeen = true
			if v != "text" && v != "json" {
				setUsageErr("cli_invalid_format", "--format 仅支持 text 或 json")
			} else {
				format = v
			}
		case strings.HasPrefix(a, "-"):
			setUsageErr("cli_unknown_flag", "存在未识别的命令行参数（原始参数已脱敏）")
		default:
			setUsageErr("cli_unexpected_arg", "存在多余的位置参数（原始参数已脱敏）")
		}
	}

	if showHelp && usageErrCode == "" {
		printMigrateUsage(stdout)
		return migrate.ExitOK
	}

	if usageErrCode != "" {
		col := migrate.NewCollector()
		col.Add(usageErrCode, migrate.SeverityError, "cli", "migrate check", usageErrMsg)
		rep, code := migrate.NewErrorReport(col)
		if format == "json" {
			return writeMigrateReport(rep, "json", stdout, stderr, code)
		}
		_ = formatSeen
		return writeMigrateReport(rep, "text", stdout, stderr, code)
	}

	if strings.TrimSpace(configPath) == "" {
		col := migrate.NewCollector()
		col.Add("cli_config_required", migrate.SeverityError, "cli", "--config", "缺少必填参数 --config")
		rep, code := migrate.NewErrorReport(col)
		return writeMigrateReport(rep, format, stdout, stderr, code)
	}

	rep, code := migrate.Check(migrate.Options{
		ConfigPath:    configPath,
		ResourcesRoot: resourcesRoot,
	})
	return writeMigrateReport(rep, format, stdout, stderr, code)
}

func writeMigrateReport(rep migrate.Report, format string, stdout, stderr io.Writer, code int) int {
	if format == "json" {
		b, err := migrate.FormatJSON(rep)
		if err != nil {
			fmt.Fprintln(stdout, `{"schema_version":1,"status":"error","counts":{},"findings":[{"code":"internal_encode_error","severity":"error","scope":"cli","path":"$","message":"JSON 序列化失败"}],"previews":[]}`)
			return migrate.ExitError
		}
		fmt.Fprintln(stdout, string(b))
		return code
	}
	fmt.Fprint(stdout, migrate.FormatText(rep))
	return code
}
