//! Per-user autostart (开机自启) via `$XDG_CONFIG_HOME/autostart/xehn.desktop`.

use std::path::{Path, PathBuf};

fn desktop_path() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("autostart").join("xehn.desktop")
}

/// Command line registered under autostart for `exe`.
pub fn autostart_command(exe: &Path) -> String {
    format!("\"{}\"", exe.display())
}

/// Whether autostart is registered for `exe`.
pub fn autostart_enabled_for(exe: &Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(desktop_path()) else {
        return false;
    };
    let expected = format!("Exec={}", autostart_command(exe));
    raw.lines().any(|line| line.trim() == expected)
}

/// Whether autostart is registered for the current executable.
pub fn autostart_enabled() -> bool {
    std::env::current_exe().is_ok_and(|exe| autostart_enabled_for(&exe))
}

/// Enable or disable autostart for `exe`.
pub fn set_autostart_for(exe: &Path, enabled: bool) -> Result<(), String> {
    let path = desktop_path();
    if enabled {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create autostart dir: {e}"))?;
        }
        let content = format!(
            "[Desktop Entry]\nType=Application\nName=XEHN\nExec={}\nX-GNOME-Autostart-enabled=true\n",
            autostart_command(exe)
        );
        std::fs::write(&path, content).map_err(|e| format!("write desktop entry: {e}"))
    } else if path.exists() {
        std::fs::remove_file(&path).map_err(|e| format!("remove desktop entry: {e}"))
    } else {
        Ok(())
    }
}

/// Enable or disable autostart for the current executable.
pub fn set_autostart(enabled: bool) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    set_autostart_for(&exe, enabled)
}

/// Raw autostart entry (for diagnostics / test restore).
pub fn read_run_raw() -> Option<String> {
    std::fs::read_to_string(desktop_path()).ok()
}

/// Write the raw autostart entry back (test restore).
pub fn write_run_raw(value: &str) -> Result<(), String> {
    let path = desktop_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create autostart dir: {e}"))?;
    }
    std::fs::write(&path, value).map_err(|e| format!("write desktop entry: {e}"))
}

/// Delete the autostart entry (test restore).
pub fn delete_run_raw() -> Result<(), String> {
    let path = desktop_path();
    if path.exists() {
        std::fs::remove_file(&path).map_err(|e| format!("remove desktop entry: {e}"))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autostart_roundtrip_restores_previous_value() {
        let original = read_run_raw();
        let exe = std::env::current_exe().expect("current exe");
        set_autostart_for(&exe, true).expect("enable autostart");
        assert!(autostart_enabled_for(&exe));
        set_autostart_for(&exe, false).expect("disable autostart");
        assert!(!autostart_enabled_for(&exe));
        assert!(read_run_raw().is_none());
        match &original {
            Some(v) => write_run_raw(v).expect("restore run value"),
            None => delete_run_raw().expect("cleanup run value"),
        }
        assert_eq!(read_run_raw(), original);
    }
}
