//! Turning the selection into a cleanup plan, and carrying it out.

use crate::model::{Category, Group, Method, Selection};
use crate::mole::{app_processes, safe_cache_path};
use crate::projects::still_safe;
use crate::size::size_of;
use crate::system;
use crate::util::{dev_server_dirs, move_to_trash, process_running, tilde, which};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
pub struct Target {
    pub path: PathBuf,
    pub size: u64,
    pub forced: bool,
    pub project: bool,
    /// A system folder: its old files are removed with sudo.
    pub admin: bool,
    /// User file or personal data: moved to the Trash, checked against `guard.rs`.
    pub trash: bool,
    /// The category key, used as the guard-rules key.
    pub guard: String,
    /// A dangling symlink: only the pointer is removed.
    pub link: bool,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum StepState {
    Pending,
    Running,
    Done,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub title: String,
    pub group: Group,
    pub method: Method,
    pub targets: Vec<Target>,
    /// Paths inside a target that belong to an unselected category or path.
    pub keep: Vec<PathBuf>,
    /// Paths a command manages, with sizes (for display and freed-space accounting).
    pub command_paths: Vec<(PathBuf, u64)>,
    /// Protected paths not selected (forceable ones can be picked in the path list).
    pub protected: Vec<(PathBuf, String, bool)>,
    /// Paths skipped right now (app running, dev server started, outside cache locations…).
    pub skipped: Vec<String>,
    /// False when the size can't be measured (Trash without Full Disk Access).
    pub size_known: bool,
    pub size: u64,
    pub state: StepState,
    pub done: usize,
    pub freed: u64,
    pub current: String,
    pub errors: Vec<String>,
    /// The category's removals go to the Trash instead of being deleted.
    pub trash: bool,
}

impl Step {
    pub fn runnable(&self) -> bool {
        !self.targets.is_empty() || (matches!(self.method, Method::Command(_)) && self.skipped.is_empty())
    }

    pub fn needs_admin(&self) -> bool {
        self.targets.iter().any(|t| t.admin)
    }
}

/// The admin password was not given: leave system folders alone.
pub fn drop_admin(steps: &mut [Step]) {
    for step in steps.iter_mut() {
        let (admin, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut step.targets).into_iter().partition(|t| t.admin);
        step.targets = rest;
        for t in admin {
            step.size = step.size.saturating_sub(t.size);
            step.skipped.push(format!("{}: admin password not given", tilde(&t.path)));
        }
    }
}

pub fn plan(cats: &[&Category], sel: &Selection) -> Vec<Step> {
    let marked: HashSet<&str> = cats.iter().map(|c| c.key.as_str()).collect();
    let servers = dev_server_dirs();
    let mut apps: HashMap<String, bool> = HashMap::new();
    let mut steps = Vec::new();
    for cat in cats {
        let mut step = Step {
            title: cat.title.clone(),
            group: cat.group,
            method: cat.method.clone(),
            targets: Vec::new(),
            keep: Vec::new(),
            command_paths: Vec::new(),
            protected: Vec::new(),
            skipped: Vec::new(),
            size_known: cat.size_known,
            size: 0,
            state: StepState::Pending,
            done: 0,
            freed: 0,
            current: String::new(),
            errors: Vec::new(),
            trash: cat.trash,
        };
        if let Method::Command(cmd) = &cat.method {
            if which(&cmd[0]).is_none() {
                step.skipped.push(format!("{} is not installed", cmd[0]));
            }
            step.command_paths = cat.items.iter().map(|i| (i.path.clone(), i.net)).collect();
            step.size = if cat.size_known { cat.found() } else { 0 };
            steps.push(step);
            continue;
        }
        for item in &cat.items {
            if sel.excluded.contains(&item.path) || fs::symlink_metadata(&item.path).is_err() {
                continue;
            }
            if let Some(project) = &item.project {
                if servers.iter().any(|cwd| cwd.starts_with(project)) {
                    step.skipped.push(format!("{}: a dev server started in this project", tilde(&item.path)));
                    continue;
                }
            } else if crate::clones::is_user_clone(&item.path) {
                // Outside the home folder: checked on its own, again now, in case the browser restarted.
                if let Some(reason) = crate::clones::keep_reason(&item.path) {
                    step.skipped.push(format!("{}: {reason}", item.path.display()));
                    continue;
                }
            } else if cat.admin {
                if system::rule_for(&item.path).is_none() {
                    continue;
                }
            } else if !safe_cache_path(&item.path) {
                step.skipped.push(format!("{}: outside known cache locations", tilde(&item.path)));
                continue;
            }
            if let Some(app) = &item.app {
                let running = *apps
                    .entry(app.clone())
                    .or_insert_with(|| app_processes(app).iter().any(|p| process_running(p)));
                if running {
                    step.skipped.push(format!("{}: {app} is running, quit it to clean this", tilde(&item.path)));
                    continue;
                }
            }
            for (key, nested) in &item.nested {
                if !marked.contains(key.as_str()) || sel.excluded.contains(nested) {
                    step.keep.push(nested.clone());
                }
            }
            step.size += item.net;
            step.targets.push(Target {
                path: item.path.clone(),
                size: item.net,
                forced: false,
                project: item.project.is_some(),
                admin: cat.admin,
                trash: cat.trash,
                guard: cat.key.clone(),
                link: cat.key == crate::stale::LINKS_KEY,
            });
        }
        for p in &cat.protected {
            if p.forceable && sel.forced.contains(&p.path) && fs::symlink_metadata(&p.path).is_ok() {
                step.size += p.size;
                step.targets.push(Target {
                    path: p.path.clone(),
                    size: p.size,
                    forced: true,
                    project: p.project.is_some(),
                    admin: false,
                    trash: false,
                    guard: String::new(),
                    link: false,
                });
            } else {
                step.protected.push((p.path.clone(), p.reason.clone(), p.forceable));
            }
        }
        step.targets.sort_by_key(|t| std::cmp::Reverse(t.size));
        steps.push(step);
    }
    steps
}

/// Make everything under `path` writable by its owner (some tools unpack read-only folders,
/// e.g. dotslash's .app bundles), so it can be deleted.
fn make_writable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let Ok(md) = fs::symlink_metadata(path) else { return };
    if md.file_type().is_symlink() {
        return;
    }
    let mode = md.permissions().mode();
    if mode & 0o200 == 0 {
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode | 0o700));
    }
    if md.is_dir() {
        if let Ok(entries) = fs::read_dir(path) {
            for entry in entries.flatten() {
                make_writable(&entry.path());
            }
        }
    }
}

/// Delete `path`, preserving `keep` paths; retries once after fixing read-only folders.
fn remove_path(path: &Path, keep: &[PathBuf]) -> std::io::Result<()> {
    match remove_path_once(path, keep) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            make_writable(path);
            remove_path_once(path, keep)
        }
        other => other,
    }
}

fn remove_path_once(path: &Path, keep: &[PathBuf]) -> std::io::Result<()> {
    let md = fs::symlink_metadata(path)?;
    if !md.is_dir() {
        return fs::remove_file(path);
    }
    let inside: Vec<PathBuf> = keep.iter().filter(|k| k.starts_with(path) && *k != path).cloned().collect();
    if inside.is_empty() {
        return fs::remove_dir_all(path);
    }
    for entry in fs::read_dir(path)?.flatten() {
        let child = entry.path();
        if inside.contains(&child) {
            continue;
        }
        if inside.iter().any(|k| k.starts_with(&child)) {
            remove_path_once(&child, &inside)?;
        } else if entry.file_type()?.is_dir() {
            fs::remove_dir_all(&child)?;
        } else {
            fs::remove_file(&child)?;
        }
    }
    Ok(())
}

/// Remove a dangling symlink, nothing else (`stale:broken`).
fn remove_link(target: &Target, dry: bool) -> Result<(), String> {
    let md = match fs::symlink_metadata(&target.path) {
        Ok(md) => md,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()), // gone, as asked
        Err(e) => return Err(e.to_string()),
    };
    if !md.is_symlink() {
        return Err("no longer a symlink, skipping".into());
    }
    if fs::metadata(&target.path).is_ok() {
        return Err("the link now resolves, skipping".into());
    }
    if !crate::guard::ok_for_trash(&target.guard, &target.path) {
        return Err("outside its category's fixed locations".into());
    }
    if dry {
        return Ok(());
    }
    fs::remove_file(&target.path).map_err(|e| e.to_string())
}

fn remove_target(target: &Target, keep: &[PathBuf], dry: bool) -> Result<(), String> {
    if target.link {
        return remove_link(target, dry);
    }
    if target.trash {
        if fs::symlink_metadata(&target.path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
            return Ok(()); // gone since the plan: done, as asked
        }
        if target.project || target.forced {
            // A dependency of a dormant project: the same Git/symlink checks as always.
            still_safe(&target.path)?;
        }
        if !crate::guard::ok_for_trash(&target.guard, &target.path) {
            return Err("outside its category's fixed locations".into());
        }
        if dry {
            return Ok(()); // every check above ran; nothing is touched
        }
        return move_to_trash(&target.path);
    }
    if target.admin {
        if system::rule_for(&target.path).is_none() {
            return Err("not a system cleanup folder".into());
        }
        return if dry { Ok(()) } else { system::clean(&target.path).map(|_| ()) };
    }
    if fs::symlink_metadata(&target.path).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(()); // removed since the scan (often by the app itself): gone, as asked
    }
    if target.project || target.forced {
        still_safe(&target.path)?;
    }
    if crate::clones::is_user_clone(&target.path) {
        // Last look before deleting: the browser may have started and taken this copy.
        if let Some(reason) = crate::clones::keep_reason(&target.path) {
            return Err(reason);
        }
    } else if !target.forced && !target.project && !safe_cache_path(&target.path) {
        return Err("outside known cache locations".into());
    }
    if dry {
        return Ok(()); // every check above ran; nothing is touched
    }
    if target.forced {
        return move_to_trash(&target.path);
    }
    match remove_path(&target.path, keep) {
        Ok(()) => Ok(()),
        // The app (or macOS) removed it between the scan and now: it is gone, as asked.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(match e.raw_os_error() {
            Some(libc::EPERM) => "macOS doesn't allow removing this (privacy protection)".into(),
            Some(libc::EACCES) if in_trash(&target.path) && owned_by_root(&target.path) => {
                "owned by root (installed by an installer): empty the Trash in Finder, it asks for your password".into()
            }
            _ => e.to_string(),
        }),
    }
}

fn in_trash(path: &Path) -> bool {
    path.starts_with(crate::util::home().join(".Trash"))
}

fn owned_by_root(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).map(|m| m.uid() == 0).unwrap_or(false)
}

/// Turn a tool's stderr into one readable line.
fn explain_failure(tool: &str, lines: &[String]) -> String {
    if lines.iter().any(|l| l.starts_with("dyld") || l.contains("Library not loaded")) {
        let lib = lines
            .iter()
            .find_map(|l| l.split("Library not loaded: ").nth(1))
            .and_then(|p| p.rsplit('/').next())
            .unwrap_or("a library");
        return format!("{tool} can't start: {lib} is missing (a Homebrew upgrade likely broke it; try `brew upgrade` / `brew reinstall`)");
    }
    let last = lines.iter().rev().find(|l| !l.trim().is_empty()).map(|l| l.trim()).unwrap_or("");
    let mut text: String = last.chars().take(160).collect();
    if last.chars().count() > 160 {
        text.push('…');
    }
    text
}

fn run_command(cmd: &[String]) -> Result<(), String> {
    let exe = which(&cmd[0]).ok_or_else(|| format!("{} not found", cmd[0]))?;
    let mut child = Command::new(exe)
        .args(&cmd[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())?;
    let mut lines = Vec::new();
    if let Some(stderr) = child.stderr.take() {
        lines.extend(BufReader::new(stderr).lines().map_while(Result::ok));
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if status.success() {
        return Ok(());
    }
    let text = explain_failure(&cmd[0], &lines);
    Err(if text.is_empty() { format!("exit status {status}") } else { text })
}

/// Run every runnable step in order, updating progress in place.
/// With `dry`, every check runs but nothing is deleted and no command runs.
pub fn execute(steps: &Arc<Mutex<Vec<Step>>>, dry: bool) {
    let count = steps.lock().unwrap().len();
    for index in 0..count {
        let (step, runnable) = {
            let mut all = steps.lock().unwrap();
            let runnable = all[index].runnable();
            all[index].state = if runnable { StepState::Running } else { StepState::Done };
            (all[index].clone(), runnable)
        };
        if !runnable {
            continue;
        }
        match &step.method {
            Method::Command(cmd) if dry => {
                let mut all = steps.lock().unwrap();
                let s = &mut all[index];
                if which(&cmd[0]).is_some() {
                    s.freed = s.size;
                } else {
                    s.errors.push(format!("{} not found", cmd[0]));
                }
                s.done = 1;
            }
            Method::Command(cmd) => {
                let paths: Vec<PathBuf> = step.command_paths.iter().map(|(p, _)| p.clone()).collect();
                let before: u64 = paths.iter().map(|p| size_of(p)).sum();
                steps.lock().unwrap()[index].current = cmd.join(" ");
                let result = run_command(cmd);
                let after: u64 = paths.iter().map(|p| size_of(p)).sum();
                let mut all = steps.lock().unwrap();
                let s = &mut all[index];
                match result {
                    Ok(()) => s.freed = if paths.is_empty() { s.size } else { before.saturating_sub(after) },
                    Err(e) => s.errors.push(e),
                }
                s.done = 1;
            }
            Method::Delete => {
                for target in &step.targets {
                    steps.lock().unwrap()[index].current = tilde(&target.path);
                    let result = remove_target(target, &step.keep, dry);
                    let mut all = steps.lock().unwrap();
                    let s = &mut all[index];
                    s.done += 1;
                    match result {
                        Ok(()) => s.freed += target.size,
                        Err(e) => s.errors.push(format!("{}: {e}", tilde(&target.path))),
                    }
                }
            }
        }
        let mut all = steps.lock().unwrap();
        all[index].state = StepState::Done;
        all[index].current.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pcleaner-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn remove_path_keeps_nested_paths() {
        let root = fixture("keep");
        let target = root.join("Google");
        fs::create_dir_all(target.join("Chrome/Default")).unwrap();
        fs::create_dir_all(target.join("Other")).unwrap();
        fs::write(target.join("Chrome/Default/a"), "x").unwrap();
        fs::write(target.join("Chrome/b"), "x").unwrap();
        fs::write(target.join("Other/c"), "x").unwrap();
        remove_path(&target, &[target.join("Chrome/Default")]).unwrap();
        assert!(target.join("Chrome/Default/a").exists(), "kept path survives");
        assert!(!target.join("Chrome/b").exists());
        assert!(!target.join("Other").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn execute_deletes_project_targets_and_reports() {
        let root = fixture("exec");
        let a = root.join("app/node_modules");
        let b = root.join("app/.next");
        fs::create_dir_all(a.join("pkg")).unwrap();
        fs::create_dir_all(&b).unwrap();
        fs::write(a.join("pkg/index.js"), vec![0u8; 10_000]).unwrap();
        let nested_repo = root.join("app/build");
        fs::create_dir_all(nested_repo.join(".git")).unwrap();
        let step = Step {
            title: "t".into(),
            group: Group::Projects,
            method: Method::Delete,
            targets: vec![
                Target { path: a.clone(), size: 10, forced: false, project: true, admin: false, trash: false, guard: String::new(), link: false },
                Target { path: b.clone(), size: 5, forced: false, project: true, admin: false, trash: false, guard: String::new(), link: false },
                Target { path: nested_repo.clone(), size: 1, forced: false, project: true, admin: false, trash: false, guard: String::new(), link: false },
            ],
            keep: vec![],
            command_paths: vec![],
            protected: vec![],
            skipped: vec![],
            size_known: true,
            size: 16,
            state: StepState::Pending,
            done: 0,
            freed: 0,
            current: String::new(),
            errors: vec![],
            trash: false,
        };
        // A dry run checks everything and reports, but deletes nothing.
        let dry = Arc::new(Mutex::new(vec![step.clone()]));
        execute(&dry, true);
        assert!(a.exists() && b.exists());
        assert_eq!(dry.lock().unwrap()[0].freed, 15);
        assert_eq!(dry.lock().unwrap()[0].errors.len(), 1, "the nested repo is refused in a dry run too");

        let steps = Arc::new(Mutex::new(vec![step]));
        execute(&steps, false);
        let s = &steps.lock().unwrap()[0];
        assert!(!a.exists() && !b.exists());
        assert!(nested_repo.join(".git").exists(), "a folder containing a Git repo is never deleted");
        assert_eq!(s.freed, 15);
        assert_eq!(s.errors.len(), 1);
        assert_eq!(s.state, StepState::Done);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn vanished_targets_count_as_done() {
        let dir = fixture("vanished");
        let target = Target {
            path: dir.join("gone.db-wal"),
            size: 10,
            forced: false,
            project: true,
            admin: false,
            trash: false,
            guard: String::new(),
            link: false,
        };
        assert!(remove_target(&target, &[], false).is_ok(), "a file the app already removed is not a failure");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn trash_targets_are_guarded() {
        // No guard key, no trash: the second allowlist refuses even a planned path.
        // (Existing, so the vanished-counts-as-done courtesy doesn't shortcut first.)
        let dir = fixture("guarded");
        let target = Target {
            path: dir.join("some-file"),
            size: 1,
            forced: false,
            project: false,
            admin: false,
            trash: true,
            guard: String::new(),
            link: false,
        };
        fs::write(&target.path, "x").unwrap();
        let error = remove_target(&target, &[], false).unwrap_err();
        assert!(error.contains("fixed locations"), "{error}");
        assert!(target.path.exists(), "nothing was touched");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn read_only_folders_are_removed() {
        use std::os::unix::fs::PermissionsExt;
        let root = fixture("readonly");
        let app = root.join("cache/X.app/Contents");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("bin"), "x").unwrap();
        fs::set_permissions(&app, fs::Permissions::from_mode(0o555)).unwrap();
        fs::set_permissions(root.join("cache/X.app"), fs::Permissions::from_mode(0o555)).unwrap();
        remove_path(&root.join("cache"), &[]).unwrap();
        assert!(!root.join("cache").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn dyld_errors_are_explained() {
        let lines = vec![
            "dyld[1]: Library not loaded: /opt/homebrew/opt/llhttp/lib/libllhttp.9.4.dylib".to_string(),
            "  Referenced from: node".to_string(),
        ];
        let text = explain_failure("pnpm", &lines);
        assert!(text.contains("libllhttp.9.4.dylib is missing"), "{text}");
    }
}
