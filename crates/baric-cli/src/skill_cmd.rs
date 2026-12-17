use crate::args::env_non_empty;
use crate::share::redact_public_text;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

pub const EMBEDDED_BARIC_SKILL_MD: &str =
    include_str!("../../../skills/baric-diagnostics/SKILL.md");

fn resolve_default_skills_root(target: &str) -> Result<PathBuf, String> {
    match target {
        "codex" => {
            if let Some(codex_home) = env_non_empty("CODEX_HOME") {
                return Ok(PathBuf::from(codex_home).join("skills"));
            }
            let home = env_non_empty("HOME")
                .ok_or("cannot resolve ~/.codex/skills without CODEX_HOME or HOME (pass --dir)")?;
            Ok(PathBuf::from(home).join(".codex").join("skills"))
        }
        "claude" => {
            let home = env_non_empty("HOME")
                .ok_or("cannot resolve ~/.claude/skills without HOME (pass --dir)")?;
            Ok(PathBuf::from(home).join(".claude").join("skills"))
        }
        "agents" => {
            let home = env_non_empty("HOME")
                .ok_or("cannot resolve ~/.agents/skills without HOME (pass --dir)")?;
            Ok(PathBuf::from(home).join(".agents").join("skills"))
        }
        other => Err(format!(
            "unsupported --target '{other}' for `baric skill install` (expected: agents|claude|codex)"
        )),
    }
}

pub fn run_skill_command(args: &[String]) -> Result<(), String> {
    let action = args.get(1).map(String::as_str).unwrap_or("print");
    match action {
        "print" | "show" => {
            print!("{EMBEDDED_BARIC_SKILL_MD}");
            Ok(())
        }
        "install" => {
            let mut target = "agents".to_string();
            let mut explicit_dir: Option<PathBuf> = None;
            let mut as_json = false;

            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--target" => {
                        i += 1;
                        target = args
                            .get(i)
                            .ok_or("missing --target value (expected: agents|claude|codex)")?
                            .to_ascii_lowercase();
                    }
                    "--dir" => {
                        i += 1;
                        explicit_dir = Some(PathBuf::from(
                            args.get(i).ok_or("missing --dir directory path")?,
                        ));
                    }
                    "--json" => as_json = true,
                    other => {
                        return Err(format!("unknown flag for `baric skill install`: '{other}'"));
                    }
                }
                i += 1;
            }

            let skills_root = match explicit_dir {
                Some(dir) => dir,
                None => resolve_default_skills_root(&target)?,
            };
            let dest_dir = skills_root.join("baric-diagnostics");
            fs::create_dir_all(&dest_dir)
                .map_err(|e| format!("failed to create skill directory {dest_dir:?}: {e}"))?;
            let skill_file = dest_dir.join("SKILL.md");

            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .mode(0o644)
                .open(&skill_file)
                .map_err(|e| format!("failed to open {skill_file:?}: {e}"))?;
            f.write_all(EMBEDDED_BARIC_SKILL_MD.as_bytes())
                .map_err(|e| format!("failed to write {skill_file:?}: {e}"))?;

            if as_json {
                let receipt = serde_json::json!({
                    "installed": true,
                    "skill": "baric-diagnostics",
                    "target": target,
                    "path": skill_file,
                    "bytes": EMBEDDED_BARIC_SKILL_MD.len(),
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&receipt).unwrap_or_default()
                );
            } else {
                let msg = format!(
                    "Installed Baric agent skill 'baric-diagnostics' -> {:?}\n",
                    skill_file
                );
                print!("{}", redact_public_text(&msg));
            }
            Ok(())
        }
        other => Err(format!(
            "unknown `baric skill` action '{other}' (expected: print | install [--target agents|claude|codex] [--dir DIR] [--json])"
        )),
    }
}
