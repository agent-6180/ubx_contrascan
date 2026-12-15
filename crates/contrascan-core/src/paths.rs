//! Per-user locations shared by the CLI and the desktop app.

use std::path::PathBuf;

fn home() -> PathBuf {
    std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

/// `%APPDATA%\UBX\ContraScan` on Windows, `$XDG_CONFIG_HOME/ubx-contrascan` or
/// `~/.config/ubx-contrascan` elsewhere; `CONTRASCAN_CONFIG_DIR` overrides.
pub fn config_dir() -> PathBuf {
    if let Ok(d) = std::env::var("CONTRASCAN_CONFIG_DIR") {
        return PathBuf::from(d);
    }
    if cfg!(windows) {
        if let Ok(a) = std::env::var("APPDATA") {
            return PathBuf::from(a).join("UBX").join("ContraScan");
        }
    }
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        return PathBuf::from(x).join("ubx-contrascan");
    }
    home().join(".config").join("ubx-contrascan")
}

/// Verified intel-pack cache.
pub fn intel_cache_dir() -> PathBuf {
    config_dir().join("intel")
}

/// `Documents\ContraScan`; `CONTRASCAN_EXPORT_DIR` overrides.
pub fn export_dir() -> PathBuf {
    if let Ok(d) = std::env::var("CONTRASCAN_EXPORT_DIR") {
        return PathBuf::from(d);
    }
    home().join("Documents").join("ContraScan")
}
