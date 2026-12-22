//! Command-line interface for the `frame-redact` screen and credential redaction engine.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use frame_redact::{DEFAULT_MARGIN_PX, SceneMetadata, plan_redactions, redact_frame};

const USAGE: &str = "\
Usage:
  frame-redact plan <scene.json> [--margin <px>] [--fail-on-full-frame]
  frame-redact redact --scene <scene.json> --in <input.rgba> --out <output.rgba> [--margin <px>]
  frame-redact --help | -h | help
  frame-redact --version | -V";

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help,
    Version,
    Plan(PlanArgs),
    Redact(RedactArgs),
}

#[derive(Debug, PartialEq, Eq)]
struct PlanArgs {
    scene_path: PathBuf,
    margin_px: u32,
    fail_on_full_frame: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct RedactArgs {
    scene_path: PathBuf,
    in_path: PathBuf,
    out_path: PathBuf,
    margin_px: u32,
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(code) => code,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(2)
        }
    }
}

fn run(args: &[String]) -> Result<ExitCode, String> {
    match parse_args(args)? {
        CliAction::Help => {
            println!("{USAGE}");
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Version => {
            println!("frame-redact {}", env!("CARGO_PKG_VERSION"));
            Ok(ExitCode::SUCCESS)
        }
        CliAction::Plan(plan_args) => run_plan(&plan_args),
        CliAction::Redact(redact_args) => run_redact(&redact_args),
    }
}

fn parse_args(args: &[String]) -> Result<CliAction, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(format!("missing subcommand\n{USAGE}"));
    };

    match cmd.as_str() {
        "--help" | "-h" | "help" => Ok(CliAction::Help),
        "--version" | "-V" => Ok(CliAction::Version),
        "plan" => parse_plan_args(rest),
        "redact" => parse_redact_args(rest),
        other => Err(format!("unknown subcommand `{other}`\n{USAGE}")),
    }
}

fn next_flag_value<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value for {flag}"))
}

fn parse_margin(raw: &str) -> Result<u32, String> {
    raw.parse::<u32>()
        .map_err(|err| format!("invalid --margin value `{raw}`: {err}"))
}

fn parse_plan_args(args: &[String]) -> Result<CliAction, String> {
    let mut scene_path: Option<PathBuf> = None;
    let mut margin_px = DEFAULT_MARGIN_PX;
    let mut fail_on_full_frame = false;

    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        if arg == "--help" || arg == "-h" {
            return Ok(CliAction::Help);
        }
        if arg == "--fail-on-full-frame" {
            fail_on_full_frame = true;
        } else if arg == "--margin" {
            let value = next_flag_value(args, &mut idx, "--margin")?;
            margin_px = parse_margin(value)?;
        } else if let Some(value) = arg.strip_prefix("--margin=") {
            margin_px = parse_margin(value)?;
        } else if arg.starts_with('-') {
            return Err(format!("unknown flag `{arg}` for `plan`"));
        } else if scene_path.is_none() {
            scene_path = Some(PathBuf::from(arg));
        } else {
            return Err(format!("unexpected positional argument `{arg}`"));
        }
        idx += 1;
    }

    let Some(scene_path) = scene_path else {
        return Err("missing required <scene.json> argument for `plan`".to_owned());
    };

    Ok(CliAction::Plan(PlanArgs {
        scene_path,
        margin_px,
        fail_on_full_frame,
    }))
}

fn parse_redact_args(args: &[String]) -> Result<CliAction, String> {
    let mut scene_path: Option<PathBuf> = None;
    let mut in_path: Option<PathBuf> = None;
    let mut out_path: Option<PathBuf> = None;
    let mut margin_px = DEFAULT_MARGIN_PX;

    let mut idx = 0;
    while let Some(arg) = args.get(idx) {
        if arg == "--help" || arg == "-h" {
            return Ok(CliAction::Help);
        }
        if arg == "--scene" {
            scene_path = Some(PathBuf::from(next_flag_value(args, &mut idx, "--scene")?));
        } else if let Some(value) = arg.strip_prefix("--scene=") {
            scene_path = Some(PathBuf::from(value));
        } else if arg == "--in" {
            in_path = Some(PathBuf::from(next_flag_value(args, &mut idx, "--in")?));
        } else if let Some(value) = arg.strip_prefix("--in=") {
            in_path = Some(PathBuf::from(value));
        } else if arg == "--out" {
            out_path = Some(PathBuf::from(next_flag_value(args, &mut idx, "--out")?));
        } else if let Some(value) = arg.strip_prefix("--out=") {
            out_path = Some(PathBuf::from(value));
        } else if arg == "--margin" {
            let value = next_flag_value(args, &mut idx, "--margin")?;
            margin_px = parse_margin(value)?;
        } else if let Some(value) = arg.strip_prefix("--margin=") {
            margin_px = parse_margin(value)?;
        } else {
            return Err(format!("unexpected argument `{arg}` for `redact`"));
        }
        idx += 1;
    }

    let Some(scene_path) = scene_path else {
        return Err("missing required --scene <scene.json>".to_owned());
    };
    let Some(in_path) = in_path else {
        return Err("missing required --in <input.rgba>".to_owned());
    };
    let Some(out_path) = out_path else {
        return Err("missing required --out <output.rgba>".to_owned());
    };

    Ok(CliAction::Redact(RedactArgs {
        scene_path,
        in_path,
        out_path,
        margin_px,
    }))
}

fn load_scene(path: &Path) -> Result<SceneMetadata, String> {
    let raw = fs::read_to_string(path)
        .map_err(|err| format!("failed to read scene {}: {err}", path.display()))?;
    serde_json::from_str(&raw)
        .map_err(|err| format!("failed to parse scene JSON {}: {err}", path.display()))
}

fn run_plan(args: &PlanArgs) -> Result<ExitCode, String> {
    let scene = load_scene(&args.scene_path)?;
    let plan = plan_redactions(&scene, args.margin_px);
    let json = serde_json::to_string_pretty(&plan)
        .map_err(|err| format!("failed to serialize redaction plan: {err}"))?;
    println!("{json}");

    if args.fail_on_full_frame && plan.fail_closed_full_frame {
        Ok(ExitCode::from(1))
    } else {
        Ok(ExitCode::SUCCESS)
    }
}

fn run_redact(args: &RedactArgs) -> Result<ExitCode, String> {
    let scene = load_scene(&args.scene_path)?;
    let mut frame_bytes = fs::read(&args.in_path).map_err(|err| {
        format!(
            "failed to read input frame {}: {err}",
            args.in_path.display()
        )
    })?;
    let receipt = redact_frame(&mut frame_bytes, &scene, args.margin_px)
        .map_err(|err| format!("redaction failed: {err}"))?;
    fs::write(&args.out_path, &frame_bytes).map_err(|err| {
        format!(
            "failed to write output frame {}: {err}",
            args.out_path.display()
        )
    })?;
    let json = serde_json::to_string_pretty(&receipt)
        .map_err(|err| format!("failed to serialize redaction receipt: {err}"))?;
    println!("{json}");
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|&item| item.to_owned()).collect()
    }

    #[test]
    fn parses_help_and_version_flags() {
        assert_eq!(parse_args(&s(&["--help"])), Ok(CliAction::Help));
        assert_eq!(parse_args(&s(&["-h"])), Ok(CliAction::Help));
        assert_eq!(parse_args(&s(&["help"])), Ok(CliAction::Help));
        assert_eq!(parse_args(&s(&["--version"])), Ok(CliAction::Version));
        assert_eq!(parse_args(&s(&["-V"])), Ok(CliAction::Version));
    }

    #[test]
    fn parses_plan_and_redact_subcommands() {
        assert_eq!(
            parse_args(&s(&[
                "plan",
                "scene.json",
                "--margin",
                "6",
                "--fail-on-full-frame",
            ])),
            Ok(CliAction::Plan(PlanArgs {
                scene_path: PathBuf::from("scene.json"),
                margin_px: 6,
                fail_on_full_frame: true,
            }))
        );

        assert_eq!(
            parse_args(&s(&[
                "redact",
                "--scene",
                "scene.json",
                "--in",
                "raw.rgba",
                "--out",
                "out.rgba",
                "--margin=4",
            ])),
            Ok(CliAction::Redact(RedactArgs {
                scene_path: PathBuf::from("scene.json"),
                in_path: PathBuf::from("raw.rgba"),
                out_path: PathBuf::from("out.rgba"),
                margin_px: 4,
            }))
        );
    }

    #[test]
    fn rejects_invalid_or_incomplete_arguments() {
        assert!(parse_args(&s(&[])).is_err());
        assert!(parse_args(&s(&["unknown"])).is_err());
        assert!(parse_args(&s(&["plan"])).is_err());
        assert!(parse_args(&s(&["plan", "scene.json", "--margin", "abc"])).is_err());
        assert!(parse_args(&s(&["plan", "scene.json", "--bogus"])).is_err());
        assert!(parse_args(&s(&["redact", "--scene", "s.json", "--in", "a.rgba"])).is_err());
    }
}
