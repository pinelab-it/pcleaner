//! Small helpers: paths, sizes, subprocesses, disk space.

use std::ffi::CString;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub fn home() -> PathBuf {
    std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/"))
}

pub fn human(bytes: u64) -> String {
    for (unit, scale) in [("TB", 1e12), ("GB", 1e9), ("MB", 1e6), ("KB", 1e3)] {
        if bytes as f64 >= scale {
            return format!("{:.1} {unit}", bytes as f64 / scale);
        }
    }
    format!("{bytes} B")
}

/// `~/…` form of a path inside the home folder.
pub fn tilde(path: &Path) -> String {
    match path.strip_prefix(home()) {
        Ok(rel) if rel.as_os_str().is_empty() => "~".into(),
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => path.display().to_string(),
    }
}

pub fn expand(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        home().join(rest)
    } else if path == "~" {
        home()
    } else {
        PathBuf::from(path)
    }
}

pub fn which(cmd: &str) -> Option<PathBuf> {
    if cmd.contains('/') {
        let path = PathBuf::from(cmd);
        return path.exists().then_some(path);
    }
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    // Homebrew-installed tools even when PATH is minimal.
    dirs.extend(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin", "/usr/local/share/dotnet"].map(PathBuf::from));
    dirs.extend([home().join(".local/bin"), home().join(".cargo/bin")]);
    dirs.into_iter().map(|d| d.join(cmd)).find(|p| p.is_file())
}

/// Run a command and return trimmed stdout when it succeeds within `timeout`.
pub fn run(cmd: &[&str], timeout: Duration) -> Option<String> {
    let exe = which(cmd[0])?;
    let mut child = Command::new(exe)
        .args(&cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut out = String::new();
        let _ = stdout.read_to_string(&mut out);
        out
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let out = reader.join().ok()?;
                return status.success().then(|| out.trim().to_string());
            }
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(_) => return None,
        }
    }
}

/// (total, available) bytes of the volume holding `path`.
pub fn disk_space(path: &Path) -> (u64, u64) {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else { return (0, 0) };
    let mut stats: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c_path.as_ptr(), &mut stats) } != 0 {
        return (0, 0);
    }
    let block = stats.f_bsize as u64;
    (stats.f_blocks as u64 * block, stats.f_bavail as u64 * block)
}

pub fn free_space() -> u64 {
    disk_space(&home()).1
}

/// Is a GUI app / process with this exact name running?
/// Is a process with this exact name running? `args:<text>` matches the command line instead.
pub fn process_running(name: &str) -> bool {
    let (flag, pattern) = match name.strip_prefix("args:") {
        Some(text) => ("-f", text),
        None => ("-x", name),
    };
    Command::new("/usr/bin/pgrep")
        .args([flag, pattern])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Directories that dev servers (node, bun, deno, next) are running in.
pub fn dev_server_dirs() -> Vec<PathBuf> {
    let out = run(
        &["lsof", "-w", "-a", "-c", "node", "-c", "bun", "-c", "deno", "-c", "next", "-d", "cwd", "-Fn"],
        Duration::from_secs(3),
    );
    out.unwrap_or_default()
        .lines()
        .filter_map(|l| l.strip_prefix('n'))
        .filter(|l| l.starts_with('/'))
        .map(PathBuf::from)
        .collect()
}

/// Move a path to the macOS Trash (recoverable).
pub fn move_to_trash(path: &Path) -> Result<(), String> {
    if Path::new("/usr/bin/trash").exists() {
        let status = Command::new("/usr/bin/trash")
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| e.to_string())?;
        return if status.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&status.stderr).trim().to_string())
        };
    }
    let script = format!(
        "tell application \"Finder\" to delete POSIX file \"{}\"",
        path.display().to_string().replace('"', "\\\"")
    );
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

/// Space used by macOS's own volumes next to System and Data in the startup container
/// (Preboot, Recovery, VM swap, Update): never cleanable, not reachable by a walk.
pub fn macos_volumes() -> u64 {
    let Some(text) = run(&["diskutil", "apfs", "list"], Duration::from_secs(10)) else { return 0 };
    let mut containers: Vec<Vec<(String, u64)>> = Vec::new();
    let mut role = String::new();
    for line in text.lines() {
        if line.starts_with("+-- Container") {
            containers.push(Vec::new());
        } else if let Some(rest) = line.split("(Role):").nth(1) {
            role = rest.rsplit('(').next().unwrap_or("").trim_end_matches(')').trim().to_string();
        } else if let Some(rest) = line.split("Capacity Consumed:").nth(1) {
            let bytes = rest.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
            if let Some(c) = containers.last_mut() {
                c.push((std::mem::take(&mut role), bytes));
            }
        }
    }
    containers
        .iter()
        .find(|c| c.iter().any(|(r, _)| r == "Data"))
        .map(|c| c.iter().filter(|(r, _)| r != "Data" && r != "System").map(|(_, b)| b).sum())
        .unwrap_or(0)
}

/// Does this terminal have Full Disk Access? (Only then can app containers, Mail,
/// Messages, Photos and the Trash be read.)
pub fn full_disk_access() -> bool {
    std::fs::File::open("/Library/Application Support/com.apple.TCC/TCC.db").is_ok()
}

/// Open System Settings at Privacy & Security → Full Disk Access.
pub fn open_full_disk_access_settings() {
    let _ = Command::new("/usr/bin/open")
        .arg("x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}
