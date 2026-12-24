#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

mod pe;
#[cfg(windows)]
mod win32;

pub fn parse_dlls_txt(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let key = trimmed.to_ascii_lowercase();
        if seen.insert(key) {
            out.push(trimmed.to_string());
        }
    }
    out
}

pub fn load_dll_list(game_dir: &Path) -> Vec<String> {
    let path = game_dir.join("dlls.txt");
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    parse_dlls_txt(&raw)
}

fn strip_verbatim_prefix(path: PathBuf) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(stripped) = raw.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{stripped}"));
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        return PathBuf::from(stripped);
    }
    path
}

pub fn resolve_game_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .map(strip_verbatim_prefix)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn resolve_target_exe(game_dir: &Path, arg: Option<&str>) -> PathBuf {
    let name = arg.filter(|s| !s.trim().is_empty()).unwrap_or("WoW.exe");
    let candidate = Path::new(name);
    let resolved = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        game_dir.join(candidate)
    };
    strip_verbatim_prefix(resolved)
}

pub fn split_target_and_args(game_dir: &Path, raw_args: &[String]) -> (PathBuf, Vec<String>) {
    match raw_args.split_first() {
        Some((first, rest)) if !first.starts_with('-') && !first.trim().is_empty() => {
            (resolve_target_exe(game_dir, Some(first)), rest.to_vec())
        }
        _ => (resolve_target_exe(game_dir, None), raw_args.to_vec()),
    }
}

fn quote_win32_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    for ch in arg.chars() {
        if ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

pub fn build_command_line(target_exe: &Path, extra_args: &[String]) -> String {
    let mut cmd = quote_win32_arg(&target_exe.to_string_lossy());
    for arg in extra_args {
        cmd.push(' ');
        cmd.push_str(&quote_win32_arg(arg));
    }
    cmd
}

fn main() -> ExitCode {
    let game_dir = resolve_game_dir();
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let (target_exe, extra_args) = split_target_and_args(&game_dir, &raw_args);
    let dlls = load_dll_list(&game_dir);

    #[cfg(windows)]
    {
        if let Err(err) = win32::launch_and_inject(&game_dir, &target_exe, &extra_args, &dlls) {
            win32::show_error("vanillaloader", &err);
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    }

    #[cfg(not(windows))]
    {
        let _ = (
            build_command_line(&target_exe, &extra_args),
            dlls,
            pe::find_export_rva,
        );
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dlls_txt_ignores_comments_blanks_and_duplicates() {
        let input =
            "\r\n# comment\r\n  nampower.dll \r\n\r\nNAMPOWER.DLL\r\nUnitXP_SP3.dll\r\n# end\r\n";
        let parsed = parse_dlls_txt(input);
        assert_eq!(parsed, vec!["nampower.dll", "UnitXP_SP3.dll"]);
    }

    #[test]
    fn resolve_target_exe_uses_default_or_relative_arg() {
        let dir = Path::new("games/octowow");
        assert_eq!(resolve_target_exe(dir, None), dir.join("WoW.exe"));
        assert_eq!(
            resolve_target_exe(dir, Some("Custom.exe")),
            dir.join("Custom.exe")
        );
    }

    #[test]
    fn split_target_and_args_preserves_flags() {
        let dir = Path::new("games/octowow");
        let args = vec!["-windowed".to_string(), "-opengl".to_string()];
        let (exe, rest) = split_target_and_args(dir, &args);
        assert_eq!(exe, dir.join("WoW.exe"));
        assert_eq!(rest, args);

        let args_with_exe = vec!["Custom.exe".to_string(), "-nosound".to_string()];
        let (exe, rest) = split_target_and_args(dir, &args_with_exe);
        assert_eq!(exe, dir.join("Custom.exe"));
        assert_eq!(rest, vec!["-nosound".to_string()]);
    }

    #[test]
    fn strip_verbatim_prefix_removes_extended_path_prefixes() {
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\Z:\home\me\Games\octowow")),
            PathBuf::from(r"Z:\home\me\Games\octowow")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"\\?\UNC\server\share\wow")),
            PathBuf::from(r"\\server\share\wow")
        );
        assert_eq!(
            strip_verbatim_prefix(PathBuf::from(r"Z:\home\me\Games\octowow")),
            PathBuf::from(r"Z:\home\me\Games\octowow")
        );
    }

    #[test]
    fn build_command_line_quotes_paths_with_spaces() {
        let exe = Path::new("C:\\Program Files\\WoW\\WoW.exe");
        let args = vec!["-windowed".to_string()];
        assert_eq!(
            build_command_line(exe, &args),
            "\"C:\\Program Files\\WoW\\WoW.exe\" -windowed"
        );
    }
}
