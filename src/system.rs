//! System-wide caches and logs that need admin rights (ported from Mole's `clean_deep_system`).
//! Only old files matching fixed patterns inside fixed folders are removed, never folders.

use crate::model::{Category, Group, Item};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

pub struct Rule {
    pub dir: &'static str,
    pub label: &'static str,
    pub patterns: &'static [&'static str],
    pub age_days: u64,
    pub depth: usize,
}

/// Mole's rules: MOLE_LOG_AGE_DAYS = MOLE_TEMP_FILE_AGE_DAYS = MOLE_CRASH_REPORT_AGE_DAYS = 7.
pub const RULES: &[Rule] = &[
    Rule { dir: "/Library/Caches", label: "System cache, temp and log files", patterns: &["*.cache", "*.tmp", "*.log"], age_days: 7, depth: 5 },
    Rule { dir: "/Library/Logs/DiagnosticReports", label: "System crash reports", patterns: &["*"], age_days: 7, depth: 1 },
    Rule { dir: "/private/var/log", label: "System logs", patterns: &["*.log", "*.gz", "*.asl"], age_days: 7, depth: 3 },
    Rule { dir: "/Library/Logs/Adobe", label: "Adobe logs", patterns: &["*"], age_days: 7, depth: 5 },
    Rule { dir: "/Library/Logs/CreativeCloud", label: "Creative Cloud logs", patterns: &["*"], age_days: 7, depth: 5 },
    Rule { dir: "/private/var/db/diagnostics", label: "System diagnostic logs", patterns: &["*"], age_days: 7, depth: 5 },
    Rule { dir: "/private/var/db/powerlog", label: "Power logs", patterns: &["*"], age_days: 7, depth: 5 },
    Rule { dir: "/private/var/db/reportmemoryexception/MemoryLimitViolations", label: "Memory limit reports", patterns: &["*"], age_days: 30, depth: 5 },
];

pub fn rule_for(path: &Path) -> Option<&'static Rule> {
    RULES.iter().find(|r| Path::new(r.dir) == path)
}

fn matches(name: &str, pattern: &str) -> bool {
    match pattern.strip_prefix('*') {
        Some("") => true,
        Some(suffix) => name.ends_with(suffix),
        None => name == pattern,
    }
}

/// Like `find -mtime +N`: modified at least N+1 whole days ago.
fn old_enough(modified: SystemTime, age_days: u64) -> bool {
    SystemTime::now().duration_since(modified).map(|d| d >= Duration::from_secs((age_days + 1) * 86_400)).unwrap_or(false)
}

/// (bytes, files, some folders unreadable) of what the rule matches, as far as this user can see.
fn measure(rule: &Rule) -> (u64, usize, bool) {
    fn walk(dir: &Path, depth: usize, rule: &Rule, acc: &mut (u64, usize, bool)) {
        let Ok(entries) = fs::read_dir(dir) else {
            acc.2 = true;
            return;
        };
        for entry in entries.flatten() {
            let Ok(md) = entry.metadata() else { continue };
            let ft = entry.file_type();
            if ft.as_ref().map(|t| t.is_symlink()).unwrap_or(true) {
                continue;
            }
            if md.is_dir() {
                if depth < rule.depth {
                    walk(&entry.path(), depth + 1, rule, acc);
                }
            } else if md.is_file() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if rule.patterns.iter().any(|p| matches(&name, p))
                    && md.modified().map(|m| old_enough(m, rule.age_days)).unwrap_or(false)
                {
                    use std::os::unix::fs::MetadataExt;
                    acc.0 += md.blocks() * 512;
                    acc.1 += 1;
                }
            }
        }
    }
    let mut acc = (0, 0, false);
    walk(Path::new(rule.dir), 1, rule, &mut acc);
    acc
}

pub fn categories() -> Vec<Category> {
    let mut cat = Category::new(
        "system:admin",
        Group::System,
        "System caches & logs (admin)",
        "Old cache, temp, log and crash-report files in system folders (Mole's system rules). Only files older than 7 days are removed, never folders.",
        "macOS and apps recreate what they need.",
    );
    cat.admin = true;
    cat.default_on = false;
    let mut hidden = false;
    for rule in RULES {
        if !Path::new(rule.dir).is_dir() {
            continue;
        }
        let (bytes, files, unreadable) = measure(rule);
        hidden |= unreadable;
        if files == 0 && !unreadable {
            continue;
        }
        let pattern = rule.patterns.join(", ");
        let mut label = format!("{}: {pattern} older than {} days, {files} files", rule.label, rule.age_days);
        if unreadable {
            label.push_str(" (+ files only admin can see)");
        }
        let mut item = Item::new(PathBuf::from(rule.dir), label);
        item.size = bytes;
        cat.items.push(item);
    }
    if hidden {
        cat.what.push_str(" Some folders can only be read by admin, so the real size may be larger.");
    }
    vec![cat]
}

/// Ask for the admin password in the terminal (the TUI must be suspended). True if sudo is ready.
pub fn authenticate() -> bool {
    Command::new("/usr/bin/sudo").args(["-v", "-p", "  Admin password for pcleaner (system caches & logs): "]).status().map(|s| s.success()).unwrap_or(false)
}

/// Remove the rule's old files with sudo (non-interactive: `authenticate` must have run).
/// Returns how many files were removed.
pub fn clean(path: &Path) -> Result<usize, String> {
    let rule = rule_for(path).ok_or("not a system cleanup folder")?;
    let mut args: Vec<String> = vec!["-n".into(), "/usr/bin/find".into(), rule.dir.into(), "-xdev".into()];
    args.extend(["-maxdepth".into(), rule.depth.to_string(), "-type".into(), "f".into(), "(".into()]);
    for (i, pattern) in rule.patterns.iter().enumerate() {
        if i > 0 {
            args.push("-o".into());
        }
        args.extend(["-name".into(), pattern.to_string()]);
    }
    args.extend([")".into(), "-mtime".into(), format!("+{}", rule.age_days), "-print".into(), "-delete".into()]);
    let out = Command::new("/usr/bin/sudo").args(&args).stdin(Stdio::null()).output().map_err(|e| e.to_string())?;
    let removed = String::from_utf8_lossy(&out.stdout).lines().count();
    if out.status.success() || removed > 0 {
        Ok(removed)
    } else {
        let err = String::from_utf8_lossy(&out.stderr);
        Err(if err.contains("password is required") || err.contains("a password") {
            "admin password not given".into()
        } else {
            err.lines().last().unwrap_or("sudo find failed").trim().chars().take(160).collect()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_and_age() {
        assert!(matches("a.log", "*.log") && matches("x", "*") && !matches("a.log.1", "*.log"));
        assert!(matches("adobegc.log", "adobegc.log"));
        let day = Duration::from_secs(86_400);
        assert!(!old_enough(SystemTime::now() - day * 7, 7));
        assert!(old_enough(SystemTime::now() - day * 8 - Duration::from_secs(60), 7));
    }

    #[test]
    fn only_fixed_folders_can_be_cleaned() {
        assert!(clean(Path::new("/Library")).is_err());
        assert!(clean(Path::new("/")).is_err());
        assert!(rule_for(Path::new("/private/var/log")).is_some());
    }
}
