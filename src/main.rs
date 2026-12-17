#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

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

pub fn resolve_game_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn resolve_target_exe(game_dir: &Path, arg: Option<&str>) -> PathBuf {
    let name = arg.filter(|s| !s.trim().is_empty()).unwrap_or("WoW.exe");
    let candidate = Path::new(name);
    if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        game_dir.join(candidate)
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        let game_dir = resolve_game_dir();
        let arg = std::env::args().nth(1);
        let target_exe = resolve_target_exe(&game_dir, arg.as_deref());
        let dlls = load_dll_list(&game_dir);

        if let Err(err) = win32::launch_and_inject(&game_dir, &target_exe, &dlls) {
            win32::show_error("octoloader", &err);
            return ExitCode::FAILURE;
        }
        ExitCode::SUCCESS
    }

    #[cfg(not(windows))]
    {
        let game_dir = resolve_game_dir();
        let _ = resolve_target_exe(&game_dir, None);
        let _ = load_dll_list(&game_dir);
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
}
