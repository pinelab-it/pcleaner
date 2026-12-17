//! Code-sign clones that Chromium browsers leave in the per-user temp area.
//!
//! On every launch (and after an update) Chrome, Edge, Brave… make an APFS clone of their app
//! in `/var/folders/…/X/<bundle id>.code_sign_clone/code_sign_clone.XXXXXX` so that macOS can
//! keep checking its signature while the app on disk is replaced. They are meant to be removed
//! when the browser quits, but often are not: they pile up, one full browser per launch, and
//! can reach well over 100 GB. Only the clone the running browser has open is needed.

use crate::model::{Category, Group, Item, Protected};
use crate::util::run;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const SUFFIX: &str = ".code_sign_clone";
const PREFIX: &str = "code_sign_clone.";
/// A clone this young may belong to a browser that is still starting: left alone.
const FRESH: Duration = Duration::from_secs(60 * 60);

/// The per-user `X` folder (sibling of `$TMPDIR`'s `T`), where code-sign clones live.
fn clone_root() -> Option<PathBuf> {
    let temp = run(&["getconf", "DARWIN_USER_TEMP_DIR"], Duration::from_secs(3))?;
    let x = Path::new(temp.trim_end_matches('/')).parent()?.join("X");
    x.is_dir().then_some(x)
}

/// `<root>/<bundle id>.code_sign_clone` folders, with their bundle id.
fn holders(root: &Path) -> Vec<(String, PathBuf)> {
    let Ok(rd) = fs::read_dir(root) else { return Vec::new() };
    rd.flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(SUFFIX)?.to_string();
            e.file_type().ok()?.is_dir().then(|| (id, e.path()))
        })
        .collect()
}

fn clones_in(holder: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(holder) else { return Vec::new() };
    rd.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(PREFIX))
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.path())
        .collect()
}

/// Is this path a clone inside a code-sign clone holder?
pub fn is_clone(path: &Path) -> bool {
    let name_ok = path.file_name().is_some_and(|n| n.to_string_lossy().starts_with(PREFIX));
    let parent_ok = path
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n.to_string_lossy().ends_with(SUFFIX));
    let in_x = path.parent().and_then(|p| p.parent()).and_then(|p| p.file_name()).is_some_and(|n| n == "X");
    name_ok && parent_ok && in_x
}

/// Clone folder names (`code_sign_clone.XXXXXX`) the running app `bundle_id` has open.
/// None when the app runs but what it uses cannot be read: then nothing of it is offered.
fn open_by(bundle_id: &str, holder: &Path) -> Option<HashSet<String>> {
    let mut pids: Vec<String> = Vec::new();
    if let Some(out) = run(&["lsappinfo", "info", "-only", "pid", "-app", bundle_id], Duration::from_secs(3)) {
        pids.extend(out.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).map(String::from));
    }
    // Processes started from inside a clone (helpers) count too.
    if let Some(out) = run(&["pgrep", "-f", &holder.to_string_lossy()], Duration::from_secs(3)) {
        pids.extend(out.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()));
    }
    if pids.is_empty() {
        return Some(HashSet::new());
    }
    let list = pids.join(",");
    let out = run(&["lsof", "-w", "-Fn", "-p", &list], Duration::from_secs(20))?;
    Some(used_clones(&out))
}

/// Clone folder names in `lsof -Fn` output.
fn used_clones(lsof: &str) -> HashSet<String> {
    lsof.lines()
        .filter_map(|l| l.strip_prefix('n'))
        .filter_map(|p| {
            let at = p.find(&format!("{SUFFIX}/{PREFIX}"))? + SUFFIX.len() + 1;
            let rest = &p[at..];
            Some(rest.split('/').next().unwrap_or(rest).to_string())
        })
        .collect()
}

fn fresh(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_none_or(|age| age < FRESH)
}

/// A clone inside *this user's* clone folder (the only place pcleaner deletes them from).
pub fn is_user_clone(path: &Path) -> bool {
    if !is_clone(path) {
        return false;
    }
    let (Some(root), Some(x)) = (clone_root(), path.parent().and_then(|p| p.parent())) else { return false };
    match (fs::canonicalize(root), fs::canonicalize(x)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Why this clone must stay, or None when it is a leftover. Asked again right before deleting.
pub fn keep_reason(path: &Path) -> Option<String> {
    let holder = path.parent()?;
    let id = holder.file_name()?.to_string_lossy().strip_suffix(SUFFIX)?.to_string();
    let name = path.file_name()?.to_string_lossy().into_owned();
    if fresh(path) {
        return Some("made in the last hour: the browser may be starting".into());
    }
    match open_by(&id, holder) {
        None => Some(format!("{id} is running and its open files cannot be read")),
        Some(open) if open.contains(&name) => Some(format!("in use by the running {id}")),
        Some(_) => None,
    }
}

pub fn category() -> Option<Category> {
    let root = clone_root()?;
    let mut cat = Category::new(
        "system:codesign-clones",
        Group::System,
        "Leftover browser app copies",
        "Copies of Chrome (and Edge, Brave… any Chromium browser) that the browser makes in the system temp \
         folder each time it starts or updates, so macOS can keep checking its signature. They should go when \
         the browser quits but often stay, one whole browser per launch. The copy the running browser uses is kept.",
        "Nothing: the browser makes a new copy the next time it starts.",
    );
    cat.default_on = true;
    for (id, holder) in holders(&root) {
        let open = open_by(&id, &holder);
        for clone in clones_in(&holder) {
            let name = clone.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let reason = if fresh(&clone) {
                Some("made in the last hour: the browser may be starting".to_string())
            } else {
                match &open {
                    None => Some(format!("{id} is running and its open files cannot be read")),
                    Some(set) if set.contains(&name) => Some(format!("in use by the running {id}")),
                    Some(_) => None,
                }
            };
            match reason {
                Some(reason) => cat.protected.push(Protected { path: clone, size: 0, reason, forceable: false, project: None }),
                None => cat.items.push(Item::new(clone, id.clone())),
            }
        }
    }
    (!cat.items.is_empty() || !cat.protected.is_empty()).then_some(cat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognises_clone_paths() {
        assert!(is_clone(Path::new("/var/folders/hx/abc/X/com.google.Chrome.code_sign_clone/code_sign_clone.qgu6Om")));
        assert!(!is_clone(Path::new("/var/folders/hx/abc/X/com.google.Chrome.code_sign_clone")));
        assert!(!is_clone(Path::new("/var/folders/hx/abc/T/com.google.Chrome.code_sign_clone/code_sign_clone.qgu6Om")));
        assert!(!is_clone(Path::new("/Users/me/code_sign_clone.x")));
    }

    #[test]
    fn reads_clones_from_lsof() {
        let out = "p62710\nfcwd\nn/\nftxt\nn/private/var/folders/hx/abc/X/com.google.Chrome.code_sign_clone/code_sign_clone.qgu6Om/Google Chrome.app/Contents/Frameworks/x.dylib\nn/usr/lib/dyld\n";
        let used = used_clones(out);
        assert_eq!(used.len(), 1);
        assert!(used.contains("code_sign_clone.qgu6Om"));
    }

    #[test]
    fn holders_and_clones_are_listed() {
        let root = std::env::temp_dir().join(format!("pcleaner-test-clones-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("X/com.example.NoSuchBrowser.code_sign_clone/code_sign_clone.AAAA")).unwrap();
        fs::create_dir_all(root.join("X/com.example.NoSuchBrowser.code_sign_clone/other")).unwrap();
        fs::create_dir_all(root.join("X/unrelated")).unwrap();
        let hs = holders(&root.join("X"));
        assert_eq!(hs.len(), 1);
        assert_eq!(hs[0].0, "com.example.NoSuchBrowser");
        let cs = clones_in(&hs[0].1);
        assert_eq!(cs.len(), 1);
        assert!(is_clone(&cs[0]));
        assert!(keep_reason(&cs[0]).is_some(), "a clone made just now is kept");
        fs::remove_dir_all(root).unwrap();
    }
}
