//! Privacy cleanup: your own activity data, opt-in and never pre-selected.
//!
//! Every removal goes to the Trash (restorable), only from the fixed locations in
//! `guard.rs`, and browsers are skipped while they run. Passwords, bookmarks and
//! extensions are never touched — only histories, cookies and site data.

use crate::model::{Category, Group, Item};
use crate::util::expand;
use std::fs;
use std::path::{Path, PathBuf};

pub fn categories() -> Vec<Category> {
    [shell_history(), recent(), quarantine(), browsers()].into_iter().flatten().collect()
}

fn empty(key: &str, title: &str, what: String, after: String) -> Category {
    let mut cat = Category::new(key, Group::Privacy, title, "", "");
    cat.what = what;
    cat.after = after;
    cat.default_on = false;
    cat
}

fn existing(paths: &[&str]) -> Vec<PathBuf> {
    paths.iter().map(|p| expand(p)).filter(|p| fs::symlink_metadata(p).is_ok()).collect()
}

fn children(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

fn shell_history() -> Option<Category> {
    let mut cat = empty(
        "privacy:histories",
        "Shell & REPL histories",
        "Command histories of zsh, bash and other shells, and of the Python, node, psql, mysql, sqlite and \
            irb REPLs, plus less's search history. Your terminal running pcleaner may add one more line when \
            it exits."
            .into(),
        "Each tool starts a fresh history; the current session may append once more on exit.".into(),
    );
    const FILES: &[(&str, &str)] = &[
        ("~/.zsh_history", "zsh commands"),
        ("~/.bash_history", "bash commands"),
        ("~/.sh_history", "sh commands"),
        ("~/.python_history", "Python REPL"),
        ("~/.node_repl_history", "node REPL"),
        ("~/.psql_history", "psql"),
        ("~/.mysql_history", "mysql"),
        ("~/.sqlite_history", "sqlite"),
        ("~/.irb_history", "irb (Ruby)"),
        ("~/.lesshst", "less searches"),
    ];
    cat.items = FILES
        .iter()
        .filter_map(|(path, label)| {
            let full = expand(path);
            fs::symlink_metadata(&full).ok().map(|_| Item::new(full, label.to_string()))
        })
        .collect();
    (!cat.items.is_empty()).then_some(cat)
}

fn recent() -> Option<Category> {
    let mut cat = empty(
        "privacy:recent",
        "Recent-app & recent-item lists",
        "macOS's Recent Applications, Recents in Finder, recent servers and similar \"recents\" lists \
            (~/Library/Application Support/com.apple.sharedfilelist). Finder may rewrite one from memory \
            until it restarts."
            .into(),
        "The lists refill as you open things. Log out or restart Finder for a full refresh."
            .into(),
    );
    let dir = expand("~/Library/Application Support/com.apple.sharedfilelist");
    cat.items = children(&dir)
        .into_iter()
        .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("com.apple.LSSharedFileList.Recent")))
        .map(|p| {
            let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            Item::new(p, name)
        })
        .collect();
    (!cat.items.is_empty()).then_some(cat)
}

fn quarantine() -> Option<Category> {
    let mut cat = empty(
        "privacy:quarantine",
        "macOS download log",
        "The QuarantineEvents database — a record of every file ever downloaded and opened on this Mac \
            (Gatekeeper's log). It holds filenames and timestamps, not the files themselves."
            .into(),
        "LaunchServices starts a new, empty log. Your downloaded files are untouched."
            .into(),
    );
    cat.items = existing(&[
        "~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
        "~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV1",
    ])
    .into_iter()
    .map(|p| Item::new(p, "download log"))
    .collect();
    (!cat.items.is_empty()).then_some(cat)
}

struct Browser {
    family: &'static str,
    app: &'static str,
    root: String,
}

/// One history/cookie file set per profile of each browser that exists here.
fn browsers() -> Option<Category> {
    const CHROMIUM_FILES: &[&str] = &["History", "History-journal", "History-wal", "Cookies", "Cookies-journal", "Cookies-wal", "Visited Links"];
    const FIREFOX_FILES: &[&str] = &["places.sqlite", "places.sqlite-wal", "places.sqlite-journal", "cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-journal"];
    const SUPPORT: &str = "Library/Application Support";
    let all = [
        Browser { family: "Chrome", app: "Chrome", root: format!("{SUPPORT}/Google/Chrome") },
        Browser { family: "Edge", app: "Edge", root: format!("{SUPPORT}/Microsoft Edge") },
        Browser { family: "Brave", app: "Brave", root: format!("{SUPPORT}/BraveSoftware/Brave-Browser") },
        Browser { family: "Vivaldi", app: "Vivaldi", root: format!("{SUPPORT}/Vivaldi") },
        Browser { family: "Arc", app: "Arc", root: format!("{SUPPORT}/Arc/User Data") },
        Browser { family: "Firefox", app: "Firefox", root: format!("{SUPPORT}/Firefox/Profiles") },
    ];

    let mut cat = empty(
        "privacy:browsers",
        "Browser history & cookies",
        "Browsing and download history, cookies and site data, per profile of every browser on this Mac \
            (Chrome, Edge, Brave, Vivaldi, Arc, Firefox, Safari). Never passwords, bookmarks, extensions, \
            or anything an app store depends on. Skipped while that browser is running."
            .into(),
        "Sites treat you as new again: sign-in cookies you pick are removed, so you sign in there once more."
            .into(),
    );

    for browser in all {
        for profile in children(&expand(&browser.root)) {
            let profile_name = profile.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            if profile.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')) {
                continue;
            }
            let files: &[&str] = if browser.family == "Firefox" { FIREFOX_FILES } else { CHROMIUM_FILES };
            for file in files {
                let path = profile.join(file);
                if fs::symlink_metadata(&path).is_ok() {
                    let mut item = Item::new(path, format!("{} · {}", browser.family, profile_name));
                    item.app = Some(browser.app.to_string());
                    cat.items.push(item);
                }
            }
        }
    }
    // Safari keeps its data in its own protected folder (readable with Full Disk Access).
    let safari = expand("~/Library/Safari");
    let safari_files = ["History.db", "History.db-wal", "History.db-journal", "Cookies.binarycookies"];
    for file in safari_files {
        let path = safari.join(file);
        if fs::symlink_metadata(&path).is_ok() {
            let mut item = Item::new(path, "Safari");
            item.app = Some("Safari".into());
            cat.items.push(item);
        }
    }
    (!cat.items.is_empty()).then_some(cat)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::home;

    #[test]
    fn browsers_come_from_real_profiles() {
        let home = home();
        // No fixture games: the real machine just must not invent categories.
        for cat in categories() {
            for item in &cat.items {
                assert!(
                    item.path.starts_with(&home),
                    "privacy items live in the home folder: {}",
                    item.path.display()
                );
                assert!(
                    item.app.is_some() || cat.key == "privacy:recent" || cat.key == "privacy:quarantine" || cat.key == "privacy:histories",
                    "browser items carry an app guard"
                );
            }
        }
    }
}
