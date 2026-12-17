//! Older versions of SDKs and toolchains kept next to a newer one.
//! The newest version in every group is always kept.

use crate::model::{Category, Group, Item};
use crate::util::expand;
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

#[derive(Clone, Copy)]
pub enum Kind {
    /// Every child folder is a version of the same thing (`build-tools/35.0.0`).
    Versions,
    /// Children are `name-version` (or `NameVersion`); versions of one name are compared.
    Prefixed,
    /// Children are opaque ids (commit hashes): keep the most recently modified.
    Newest,
}

/// Folders holding versions (`*` patterns allowed). Kept general: any tool that lays out
/// versions this way is covered once its folder is listed here.
const HOLDERS: &[(&str, Kind)] = &[
    ("~/Library/Android/sdk/build-tools", Kind::Versions),
    ("~/Library/Android/sdk/ndk", Kind::Versions),
    ("~/Library/Android/sdk/cmake", Kind::Versions),
    ("~/Library/Android/sdk/platforms", Kind::Versions),
    ("~/Library/Android/sdk/sources", Kind::Versions),
    ("~/Library/Arduino15/packages/*/tools/*", Kind::Versions),
    ("~/Library/Arduino15/packages/*/hardware/*", Kind::Versions),
    ("~/.espressif/tools/*", Kind::Versions),
    ("~/.dotnet/sdk", Kind::Versions),
    ("~/.dotnet/shared/*", Kind::Versions),
    ("~/Library/Application Support/Godot/export_templates", Kind::Versions),
    ("~/.vscode/extensions", Kind::Prefixed),
    ("~/.vscode-insiders/extensions", Kind::Prefixed),
    ("~/.cursor/extensions", Kind::Prefixed),
    ("~/.windsurf/extensions", Kind::Prefixed),
    ("~/.konan", Kind::Prefixed),
    ("~/.cache/ms-playwright", Kind::Prefixed),
    ("~/Library/Caches/ms-playwright", Kind::Prefixed),
    ("~/.cache/puppeteer/*", Kind::Prefixed),
    ("~/Library/Application Support/JetBrains", Kind::Prefixed),
    ("~/Library/Application Support/Google/AndroidStudio*", Kind::Prefixed),
    ("~/Library/Application Support/Code/CachedData", Kind::Newest),
    ("~/Library/Application Support/Code - Insiders/CachedData", Kind::Newest),
    ("~/Library/Application Support/Cursor/CachedData", Kind::Newest),
    ("~/Library/Application Support/Windsurf/CachedData", Kind::Newest),
    ("~/Library/Application Support/VSCodium/CachedData", Kind::Newest),
];

/// Numbers in a version string: "android-36.1" → [36, 1].
pub fn version_key(name: &str) -> Vec<u64> {
    name.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect()
}

/// The name part of `name-version` / `NameVersion`, or None when there is no version.
pub fn product_of(name: &str) -> Option<&str> {
    let bytes = name.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i - 1] == b'-' && bytes[i].is_ascii_digit() {
            return Some(&name[..i - 1]);
        }
    }
    let first_digit = name.find(|c: char| c.is_ascii_digit())?;
    (first_digit > 0).then(|| &name[..first_digit])
}

fn modified(path: &PathBuf) -> SystemTime {
    fs::symlink_metadata(path).and_then(|m| m.modified()).unwrap_or(SystemTime::UNIX_EPOCH)
}

/// Real (non-symlink, non-hidden) folders inside `dir`.
fn folders(dir: &PathBuf) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else { return Vec::new() };
    rd.flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .map(|e| e.path())
        .collect()
}

/// All but the newest of `group`, each with the name of the version that is kept.
fn older(mut group: Vec<PathBuf>, by_time: bool) -> Vec<(PathBuf, String)> {
    if group.len() < 2 {
        return Vec::new();
    }
    group.sort_by(|a, b| {
        let name = |p: &PathBuf| p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let order = if by_time { std::cmp::Ordering::Equal } else { version_key(&name(a)).cmp(&version_key(&name(b))) };
        order.then_with(|| modified(a).cmp(&modified(b)))
    });
    let newest = group.pop().unwrap();
    let kept = newest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    group.into_iter().map(|p| (p, kept.clone())).collect()
}

fn holders(pattern: &str) -> Vec<PathBuf> {
    let full = expand(pattern);
    if !pattern.contains('*') {
        return vec![full];
    }
    glob::glob(&full.to_string_lossy()).map(|g| g.flatten().filter(|p| p.is_dir()).collect()).unwrap_or_default()
}

/// Older versions inside `dir` (each with the version that is kept).
pub fn older_in(dir: &PathBuf, kind: Kind) -> Vec<(PathBuf, String)> {
    let children = folders(dir);
    match kind {
        Kind::Versions => older(
            children.into_iter().filter(|p| p.file_name().is_some_and(|n| !version_key(&n.to_string_lossy()).is_empty())).collect(),
            false,
        ),
        Kind::Newest => older(children, true),
        Kind::Prefixed => {
            let mut groups: HashMap<String, Vec<PathBuf>> = HashMap::new();
            for child in children {
                let name = child.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if let Some(product) = product_of(&name) {
                    groups.entry(product.to_string()).or_default().push(child);
                }
            }
            groups.into_values().flat_map(|g| older(g, false)).collect()
        }
    }
}

pub fn category() -> Option<Category> {
    let mut cat = Category::new(
        "dev:oldversions",
        Group::Dev,
        "Older SDK & toolchain versions",
        "Older versions kept next to a newer one: Android SDK build-tools/NDK/platforms, Arduino cores and tools, \
         ESP-IDF tools, .NET SDKs, Godot export templates, editor extensions, Playwright browsers, JetBrains and \
         Android Studio settings of old releases. The newest version is always kept.",
        "A project pinned to an old version downloads it again (Android Gradle plugin, Arduino IDE, idf.py) or asks you to install it.",
    );
    cat.default_on = false;
    for (pattern, kind) in HOLDERS {
        for dir in holders(pattern) {
            for (path, kept) in older_in(&dir, *kind) {
                cat.items.push(Item::new(path, format!("newer kept: {kept}")));
            }
        }
    }
    (!cat.items.is_empty()).then_some(cat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_products() {
        assert!(version_key("36.1.0") > version_key("36.0.0"));
        assert!(version_key("android-36.1") > version_key("android-36"));
        assert!(version_key("37.0.0") > version_key("36.1.0"));
        assert_eq!(product_of("ms-python.python-2024.1.0-darwin-arm64"), Some("ms-python.python"));
        assert_eq!(product_of("chromium-1140"), Some("chromium"));
        assert_eq!(product_of("chromium_headless_shell-1140"), Some("chromium_headless_shell"));
        assert_eq!(product_of("IntelliJIdea2024.3"), Some("IntelliJIdea"));
        assert_eq!(product_of("kotlin-native-prebuilt-macos-aarch64-2.0.0"), Some("kotlin-native-prebuilt-macos-aarch64"));
        assert_eq!(product_of("consentOptions"), None);
        assert_eq!(product_of("1.0"), None);
    }

    #[test]
    fn newest_is_always_kept() {
        let root = std::env::temp_dir().join(format!("pcleaner-test-versions-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for v in ["35.0.0", "36.1.0", "36.0.0"] {
            fs::create_dir_all(root.join(v)).unwrap();
        }
        let old = older(folders(&root), false);
        let names: Vec<String> = old.iter().map(|(p, _)| p.file_name().unwrap().to_string_lossy().into_owned()).collect();
        assert_eq!(names, vec!["35.0.0", "36.0.0"]);
        assert!(old.iter().all(|(_, kept)| kept == "36.1.0"));
        assert!(older(vec![root.join("35.0.0")], false).is_empty(), "a single version is never offered");
        fs::remove_dir_all(root).unwrap();
    }
}
