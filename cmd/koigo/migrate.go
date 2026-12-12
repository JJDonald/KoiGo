package main

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/JJDonald/KoiGo/internal/migrate"
)

func migrateCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printMigrateUsage(stderr)
		return migrate.ExitError
	}

	switch args[0] {
	case "check":
		return migrateCheckCommand(args[1:], stdout, stderr)
	case "plan":
		return migratePlanCommand(args[1:], stdout, stderr)
	case "apply":
		return migrateApplyCommand(ctx, args[1:], stdout, stderr)
	case "help", "-h", "--help":
		printMigrateUsage(stdout)
		return migrate.ExitOK
	default:
		fmt.Fprintln(stderr, "migrate: unknown subcommand (expected 'check', 'plan', or 'apply')")
		printMigrateUsage(stderr)
		return migrate.ExitError
	}
}

func printMigrateUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  koigo migrate check --config <koipy.yaml> [--resources <root>] [--format text|json]
  koigo migrate plan  --config <koipy.yaml> --target <trial.db> --key-env <ENV> --index-key-env <ENV> [--resources <root>] [--format text|json]
  koigo migrate apply --config <koipy.yaml> --target <trial.db> --key-env <ENV> --index-key-env <ENV> --expect-plan <plan_id> [--resources <root>] [--format text|json]

Read-only Koipy compatibility preflight (check), non-mutating dynamic trial plan (plan),
and isolated single-transaction encrypted SQLite trial import (apply).
Note: --key-env and --index-key-env accept environment variable NAMES only (never raw keys).
      --force and target overwrite/wipe flags are prohibited.

Exit codes:
  0  Completed cleanly (or safe identical-plan replay on apply)
  1  Missing/invalid CLI flags or keys, unreadable/malformed YAML, duplicate YAML keys, I/O/DB error, or commit_unknown
  2  Blocking findings, plan mismatch/drift, or target database conflict`)
}

func prescanFormat(args []string) string {
	format := "text"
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
	return format
}

// migrateCheckCommand parses flags manually so raw flag values (e.g. sensitive paths or bogus args)
// are never echoed by Go's flag package, and `--format json` always yields a single sanitized JSON
// document on stdout even on usage/input errors.
func migrateCheckCommand(args []string, stdout, stderr io.Writer) int {
	var (
		configPath    string
		resourcesRoot string
		format        = prescanFormat(args)
		showHelp      bool
		usageErrCode  string
		usageErrMsg   string
	)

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
				if v != "text" && v != "json" {
					setUsageErr("cli_invalid_format", "--format 仅支持 text 或 json")
				} else {
					format = v
				}
			}
		case strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "-format="):
			eq := strings.IndexByte(a, '=')
			v := strings.ToLower(strings.TrimSpace(a[eq+1:]))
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
		return writeMigrateReport(rep, format, stdout, stderr, code)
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

func migratePlanCommand(args []string, stdout, stderr io.Writer) int {
	var (
		configPath    string
		targetPath    string
		resourcesRoot string
		keyEnv        string
		indexKeyEnv   string
		format        = prescanFormat(args)
		showHelp      bool
		usageErrCode  string
		usageErrMsg   string
	)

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
		case a == "--force" || a == "-force" || strings.HasPrefix(a, "--force=") || strings.HasPrefix(a, "-force="):
			setUsageErr("cli_force_prohibited", "禁止使用 --force 或一键忽略/覆盖参数")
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
		case a == "--target" || a == "-target":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--target 缺少参数值")
			} else {
				i++
				targetPath = args[i]
			}
		case strings.HasPrefix(a, "--target="):
			targetPath = strings.TrimPrefix(a, "--target=")
		case strings.HasPrefix(a, "-target="):
			targetPath = strings.TrimPrefix(a, "-target=")
		case a == "--key-env" || a == "-key-env":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--key-env 缺少参数值")
			} else {
				i++
				keyEnv = args[i]
			}
		case strings.HasPrefix(a, "--key-env="):
			keyEnv = strings.TrimPrefix(a, "--key-env=")
		case strings.HasPrefix(a, "-key-env="):
			keyEnv = strings.TrimPrefix(a, "-key-env=")
		case a == "--index-key-env" || a == "-index-key-env":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--index-key-env 缺少参数值")
			} else {
				i++
				indexKeyEnv = args[i]
			}
		case strings.HasPrefix(a, "--index-key-env="):
			indexKeyEnv = strings.TrimPrefix(a, "--index-key-env=")
		case strings.HasPrefix(a, "-index-key-env="):
			indexKeyEnv = strings.TrimPrefix(a, "-index-key-env=")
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
				if v != "text" && v != "json" {
					setUsageErr("cli_invalid_format", "--format 仅支持 text 或 json")
				} else {
					format = v
				}
			}
		case strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "-format="):
			eq := strings.IndexByte(a, '=')
			v := strings.ToLower(strings.TrimSpace(a[eq+1:]))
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
		rep, code := migrate.NewPlanErrorReport(usageErrCode, "cli", "migrate plan", usageErrMsg)
		return writePlanReport(rep, format, stdout, stderr, code)
	}

	rep, code := migrate.Plan(migrate.PlanOptions{
		ConfigPath:    configPath,
		TargetPath:    targetPath,
		ResourcesRoot: resourcesRoot,
		KeyEnv:        keyEnv,
		IndexKeyEnv:   indexKeyEnv,
	})
	return writePlanReport(rep, format, stdout, stderr, code)
}

func migrateApplyCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	var (
		configPath    string
		targetPath    string
		resourcesRoot string
		keyEnv        string
		indexKeyEnv   string
		expectPlan    string
		format        = prescanFormat(args)
		showHelp      bool
		usageErrCode  string
		usageErrMsg   string
	)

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
		case a == "--force" || a == "-force" || strings.HasPrefix(a, "--force=") || strings.HasPrefix(a, "-force="):
			setUsageErr("cli_force_prohibited", "禁止使用 --force 或清库覆盖参数；如目标已占用请新建隔离目标路径")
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
		case a == "--target" || a == "-target":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--target 缺少参数值")
			} else {
				i++
				targetPath = args[i]
			}
		case strings.HasPrefix(a, "--target="):
			targetPath = strings.TrimPrefix(a, "--target=")
		case strings.HasPrefix(a, "-target="):
			targetPath = strings.TrimPrefix(a, "-target=")
		case a == "--key-env" || a == "-key-env":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--key-env 缺少参数值")
			} else {
				i++
				keyEnv = args[i]
			}
		case strings.HasPrefix(a, "--key-env="):
			keyEnv = strings.TrimPrefix(a, "--key-env=")
		case strings.HasPrefix(a, "-key-env="):
			keyEnv = strings.TrimPrefix(a, "-key-env=")
		case a == "--index-key-env" || a == "-index-key-env":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--index-key-env 缺少参数值")
			} else {
				i++
				indexKeyEnv = args[i]
			}
		case strings.HasPrefix(a, "--index-key-env="):
			indexKeyEnv = strings.TrimPrefix(a, "--index-key-env=")
		case strings.HasPrefix(a, "-index-key-env="):
			indexKeyEnv = strings.TrimPrefix(a, "-index-key-env=")
		case a == "--expect-plan" || a == "-expect-plan":
			if i+1 >= len(args) {
				setUsageErr("cli_flag_missing_value", "--expect-plan 缺少参数值")
			} else {
				i++
				expectPlan = args[i]
			}
		case strings.HasPrefix(a, "--expect-plan="):
			expectPlan = strings.TrimPrefix(a, "--expect-plan=")
		case strings.HasPrefix(a, "-expect-plan="):
			expectPlan = strings.TrimPrefix(a, "-expect-plan=")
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
				if v != "text" && v != "json" {
					setUsageErr("cli_invalid_format", "--format 仅支持 text 或 json")
				} else {
					format = v
				}
			}
		case strings.HasPrefix(a, "--format=") || strings.HasPrefix(a, "-format="):
			eq := strings.IndexByte(a, '=')
			v := strings.ToLower(strings.TrimSpace(a[eq+1:]))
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
		rep, code := migrate.NewApplyErrorReport(usageErrCode, "cli", "migrate apply", usageErrMsg)
		return writeApplyReport(rep, format, stdout, stderr, code)
	}

	rep, code := migrate.Apply(ctx, migrate.ApplyOptions{
		ConfigPath:    configPath,
		TargetPath:    targetPath,
		ResourcesRoot: resourcesRoot,
		KeyEnv:        keyEnv,
		IndexKeyEnv:   indexKeyEnv,
		ExpectPlanID:  expectPlan,
	})
	return writeApplyReport(rep, format, stdout, stderr, code)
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

func writePlanReport(rep migrate.PlanReport, format string, stdout, stderr io.Writer, code int) int {
	if format == "json" {
		b, err := migrate.FormatPlanJSON(rep)
		if err != nil {
			fmt.Fprintln(stdout, `{"schema_version":1,"status":"error","policy_version":"m06-v2","target_schema":3,"source_summary":{},"decisions":[],"findings":[{"code":"internal_encode_error","severity":"error","impact":"error","scope":"cli","path":"$","message":"JSON 序列化失败"}]}`)
			return migrate.ExitError
		}
		fmt.Fprintln(stdout, string(b))
		return code
	}
	fmt.Fprint(stdout, migrate.FormatPlanText(rep))
	return code
}

func writeApplyReport(rep migrate.ApplyReport, format string, stdout, stderr io.Writer, code int) int {
	if format == "json" {
		b, err := migrate.FormatApplyJSON(rep)
		if err != nil {
			fmt.Fprintln(stdout, `{"schema_version":1,"status":"error","replayed":false,"findings":[{"code":"internal_encode_error","severity":"error","impact":"error","scope":"cli","path":"$","message":"JSON 序列化失败"}]}`)
			return migrate.ExitError
		}
		fmt.Fprintln(stdout, string(b))
		return code
	}
	fmt.Fprint(stdout, migrate.FormatApplyText(rep))
	return code
}
