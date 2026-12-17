//! The fixed locations a Stale / Privacy / Security item may be removed from.
//!
//! A second, explicit allowlist, checked right before anything is trashed: even if
//! a wrong path ever reached the cleanup plan with a "move to Trash" flag, it is
//! refused here. Only whole, top-level items in the folders the scan actually read
//! count; deeper or unrelated paths never pass.

use crate::util::home;
use crate::walk::{DEPENDENCY_NAMES, FILE_ARTIFACTS};
use std::path::Path;

/// Files a browser-history cleanup may remove (Chrome-style, Firefox and Safari names).
const BROWSER_FILES: &[&str] = &[
    "History", "History-journal", "History-wal", "History.db", "History.db-journal", "History.db-wal",
    "Cookies", "Cookies-journal", "Cookies-wal", "Cookies.binarycookies",
    "Visited Links", "places.sqlite", "places.sqlite-journal", "places.sqlite-wal",
    "cookies.sqlite", "cookies.sqlite-journal", "cookies.sqlite-wal",
];

/// Chromium-style browser roots (under ~/Library/Application Support) and Firefox's
/// profile folder; Safari has its own folder (~/Library/Safari).
const BROWSER_ROOTS: &[&str] = &[
    "Google/Chrome", "Chromium", "BraveSoftware/Brave-Browser", "Microsoft Edge", "Vivaldi",
    "Arc/User Data", "Firefox/Profiles",
];

fn is_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).map(|m| m.is_file()).unwrap_or(false)
}

fn is_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).map(|m| m.is_dir()).unwrap_or(false)
}

/// The full check, against an explicit home folder (tests use a fixture one).
pub fn ok_for_trash_in(home: &Path, key: &str, path: &Path) -> bool {
    if key.is_empty() {
        return false;
    }
    // No whole-home sweeps, no escapes.
    if path == Path::new("/") || path == home {
        return false;
    }
    if !path.components().all(|c| c != std::path::Component::ParentDir) {
        return false;
    }
    // Trash holds real items: not symlinks, except the dead-link cleanup.
    if path.is_symlink() && key != "stale:links" {
        return false;
    }
    let is_parent = |rel: &str| path.parent().is_some_and(|p| p == home.join(rel).as_path());

    match key {
        // Whole items sitting directly in Downloads or Desktop.
        "stale:installers" | "stale:downloads" => is_parent("Downloads") || is_parent("Desktop"),
        // One folder per device, directly inside MobileSync/Backup.
        "stale:ios" => is_parent("Library/Application Support/MobileSync/Backup"),
        // A plist directly in Preferences, or a container directly in Containers.
        "stale:apps" => (is_parent("Library/Preferences") && is_file(path)) || (is_parent("Library/Containers") && is_dir(path)),
        // Only the dependency folders the walk classified.
        "stale:project-deps" => path.starts_with(home) && path.file_name().is_some_and(|n| {
            let n = n.to_string_lossy().into_owned();
            DEPENDENCY_NAMES.contains(&n.as_str()) || FILE_ARTIFACTS.contains(&n.as_str())
        }),
        // Dead symlinks (the deletion itself re-checks they are still dangling).
        "stale:links" => path.starts_with(home),
        // Shell and REPL histories: a dot file directly in the home folder.
        "privacy:histories" => is_parent("") && is_file(path) && path.file_name().is_some_and(|n| {
            let n = n.to_string_lossy();
            n.starts_with('.') && (n.ends_with("_history") || n == ".lesshst")
        }),
        // Files directly in the sharedfilelist folder.
        "privacy:recent" => path.starts_with(home.join("Library/Application Support/com.apple.sharedfilelist")) && is_file(path),
        // The download log under its exact name prefix, directly in Preferences.
        "privacy:quarantine" => is_parent("Library/Preferences") && path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with("com.apple.LaunchServices.QuarantineEvents")),
        // History/cookies files of the known browsers, never anything else around them.
        "privacy:browsers" => is_file(path) && path.file_name().is_some_and(|n| BROWSER_FILES.contains(&n.to_str().unwrap_or(""))) && {
            path.starts_with(home.join("Library/Safari"))
                || BROWSER_ROOTS.iter().any(|s| path.starts_with(home.join("Library/Application Support").join(s)))
        },
        // Launch items live in exactly these folders.
        "security:persistence" => ["Library/LaunchAgents", "Library/LaunchDaemons"].iter().any(|d| is_parent(d))
            || ["/Library/LaunchAgents", "/Library/LaunchDaemons"].iter().any(|d| path.parent() == Some(Path::new(*d))),
        // A stray key or credential file, only at the top level of these folders.
        "security:secrets" => {
            ["Downloads", "Desktop", "Documents"].iter().any(|d| path.parent() == Some(&home.join(d)) && is_file(path))
                || (path.parent() == Some(home) && is_file(path))
        }
        _ => false,
    }
}

/// The check against the real home folder.
pub fn ok_for_trash(key: &str, path: &Path) -> bool {
    ok_for_trash_in(&home(), key, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn fixture(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pcleaner-test-guard-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for d in [
            "Downloads", "Desktop", "Documents", "Library/Preferences", "Library/Containers",
            "Library/Application Support/com.apple.sharedfilelist",
            "Library/Application Support/Google/Chrome/Default",
            "Library/Application Support/Firefox/Profiles/abc123",
            "Library/Application Support/MobileSync/Backup/uuid",
            "Library/LaunchAgents", "Library/LaunchDaemons",
            "proj/node_modules", "proj/src", ".ssh",
        ] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        dir
    }

    fn write(home: &Path, rel: &str) -> PathBuf {
        let path = home.join(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&path, "x").unwrap();
        path
    }

    #[test]
    fn expected_locations_pass() {
        let home = fixture("expected_locations_pass");
        // Whole files in the allowed top-level folders.
        for rel in [
            "Downloads/installer.dmg", "Desktop/setup.exe", "Downloads/notes.txt",
            "Library/Preferences/com.vendor.app.plist",
            ".zsh_history", ".lesshst",
            "Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentApplications.sfl2",
            "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2",
            "Library/Application Support/Google/Chrome/Default/History",
            "Library/Application Support/Firefox/Profiles/abc123/places.sqlite",
            "Library/Safari/History.db",
            "Downloads/key.pem", "Documents/.env", ".env",
            "Library/LaunchAgents/com.vendor.app.plist",
        ] {
            write(&home, rel);
        }
        // The iOS backup and the container are folders; create a marker inside.
        write(&home, "Library/Application Support/MobileSync/Backup/uuid/Info.plist");
        write(&home, "Library/Containers/com.vendor.app/marker");
        let yes: Vec<(&str, &str)> = vec![
            ("stale:installers", "Downloads/installer.dmg"),
            ("stale:installers", "Desktop/setup.exe"),
            ("stale:downloads", "Downloads/notes.txt"),
            ("stale:ios", "Library/Application Support/MobileSync/Backup/uuid"),
            ("stale:apps", "Library/Preferences/com.vendor.app.plist"),
            ("stale:apps", "Library/Containers/com.vendor.app"),
            ("stale:project-deps", "proj/node_modules"),
            ("privacy:histories", ".zsh_history"),
            ("privacy:histories", ".lesshst"),
            ("privacy:recent", "Library/Application Support/com.apple.sharedfilelist/com.apple.LSSharedFileList.RecentApplications.sfl2"),
            ("privacy:quarantine", "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"),
            ("privacy:browsers", "Library/Application Support/Google/Chrome/Default/History"),
            ("privacy:browsers", "Library/Application Support/Firefox/Profiles/abc123/places.sqlite"),
            ("privacy:browsers", "Library/Safari/History.db"),
            ("security:secrets", "Downloads/key.pem"),
            ("security:secrets", "Documents/.env"),
            ("security:secrets", ".env"),
            ("security:persistence", "Library/LaunchAgents/com.vendor.app.plist"),
        ];
        for (key, rel) in yes {
            assert!(ok_for_trash_in(&home, key, &home.join(rel)), "expected {key} ok for {rel}");
        }
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn nested_random_or_wrong_paths_fail() {
        let home = fixture("nested_random_or_wrong_paths_fail");
        fs::create_dir_all(home.join("Downloads/nested")).unwrap();
        fs::create_dir_all(home.join("Library/Application Support/RandomApp")).unwrap();
        fs::create_dir_all(home.join("Library/Caches/Google/Chrome")).unwrap();
        let history = write(&home, "Library/Application Support/RandomApp/History");
        let wrong: Vec<(&str, PathBuf)> = vec![
            ("stale:downloads", home.join("Documents/stuff")),
            ("stale:downloads", home.join("Downloads/nested/x")),
            ("stale:apps", home.join("Library/Preferences/sub/x.plist")),
            ("privacy:histories", home.join(".bash/History")),
            ("privacy:browsers", history),
            ("privacy:browsers", home.join("Library/Caches/Google/Chrome/History")),
            ("privacy:browsers", write(&home, "Library/Application Support/Google/Chrome/Default/Login Data")),
            ("security:secrets", home.join(".ssh/id_rsa")),
            ("security:secrets", home.join("Documents/nested/key.pem")),
            ("security:persistence", home.join("Library/com.vendor.plist")),
            ("stale:project-deps", home.join("proj/src")),
        ];
        for (key, path) in wrong {
            assert!(!ok_for_trash_in(&home, key, &path), "expected {key} refused for {}", path.display());
        }
        assert!(!ok_for_trash_in(&home, "stale:downloads", &home));
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn unknown_keys_never_pass() {
        let home = fixture("unknown_keys_never_pass");
        let path = write(&home, "Downloads/x");
        assert!(!ok_for_trash_in(&home, "local:mine", &path));
        assert!(!ok_for_trash_in(&home, "", &path));
        assert!(!ok_for_trash_in(&home, "stale:whatever", &path));
        fs::remove_dir_all(home).unwrap();
    }
}
