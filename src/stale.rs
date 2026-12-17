//! Stale user files: things untouched for 6+ months, found in fixed places.
//! Everything here is optional (never pre-selected) and moved to the Trash,
//! never deleted outright; every removal is re-checked in `guard.rs`.

use crate::model::{Category, Group, Item};
use crate::util::{home, run};
use crate::walk::{DEPENDENCY_NAMES, FILE_ARTIFACTS, FoundProject};
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs::{self, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Six months, as the user picked: 183 days.
pub const STALE_SECS: u64 = 183 * 24 * 60 * 60;
/// The dead-link category, routed to a direct link removal instead of the Trash.
pub const LINKS_KEY: &str = "stale:links";

const INSTALLER_SUFFIXES: &[&str] =
    &[".dmg", ".pkg", ".zip", ".tgz", ".tar.gz", ".tar.bz2", ".tbz2", ".7z", ".iso", ".xip"];
const PARTIAL_SUFFIXES: &[&str] = &[".crdownload", ".download", ".part", ".partial"];

fn children_of(dir: &Path) -> Vec<(PathBuf, Metadata)> {
    fs::read_dir(dir)
        .map(|rd| rd.flatten().filter_map(|e| e.metadata().ok().map(|md| (e.path(), md))).collect())
        .unwrap_or_default()
}

fn age_of(path: &Path) -> Option<u64> {
    match fs::symlink_metadata(path) {
        Ok(md) => {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
            Some(now.saturating_sub(md.mtime().unsigned_abs()))
        }
        Err(_) => None,
    }
}

fn older(path: &Path) -> bool {
    age_of(path).is_some_and(|age| age >= STALE_SECS)
}

/// Seconds since the epoch as `2025-03-02`.
pub fn date_of(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let day = doy - (153 * mp + 2) / 5 + 1;
    let year = if month <= 2 { year + 1 } else { year };
    format!("{year:04}-{month:02}-{day:02}")
}

fn date_label(path: &Path) -> String {
    fs::symlink_metadata(path).map(|md| date_of(md.mtime())).unwrap_or_default()
}

fn is_installer(path: &Path) -> bool {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    INSTALLER_SUFFIXES.iter().any(|s| name.ends_with(s))
}

fn plain_name(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()).is_some_and(|n| !n.starts_with('.'))
}

fn children(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir).map(|rd| rd.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

pub fn basic() -> Vec<Category> {
    basic_in(&home())
}

pub fn basic_in(home: &Path) -> Vec<Category> {
    let dl = home.join("Downloads");
    let dt = home.join("Desktop");

    let mut installers = Category::new(
        "stale:installers",
        Group::Stale,
        "Old installers & archives",
        "Installer and archive files (.dmg, .pkg, .zip…) in Downloads and Desktop, untouched for 6+ months. \
            The apps they installed are not affected.",
        "Moved to the Trash. Installers for installed apps have done their job; the rest can be re-downloaded.",
    );
    installers.default_on = false;
    let mut downloads = Category::new(
        "stale:downloads",
        Group::Stale,
        "Untouched downloads",
        "Everything else sitting directly in Downloads — files and folders — that no program or person has touched for 6+ months. \
            Partial downloads (.crdownload, .part) are skipped.",
        "Moved to the Trash. Restore anything you still want from the Trash afterwards.",
    );
    downloads.default_on = false;
    let mut backups = Category::new(
        "stale:ios",
        Group::Stale,
        "Old iPhone/iPad backups",
        "Full device backups in ~/Library/Application Support/MobileSync/Backup, older than 6 months.",
        "Moved to the Trash. Your device's data is untouched; a fresh backup is made on the next sync.",
    );
    backups.default_on = false;

    for dir in [&dl, &dt] {
        for (path, _) in children_of(dir).into_iter().filter(|(p, _)| plain_name(p) && older(p)) {
            if is_installer(&path) {
                installers.items.push(Item::new(path, "installer / archive"));
            }
        }
    }
    let claimed: HashSet<PathBuf> = installers.items.iter().map(|i| i.path.clone()).collect();
    for (path, _) in
        children_of(&dl).into_iter().filter(|(p, _)| plain_name(p) && !claimed.contains(p) && !PARTIAL_SUFFIXES.iter().any(|s| p.to_string_lossy().to_lowercase().ends_with(s)) && older(p))
    {
        let label = format!("untouched since {}", date_label(&path));
        downloads.items.push(Item::new(path, label));
    }
    for (path, _) in children_of(&home.join("Library/Application Support/MobileSync/Backup"))
        .into_iter()
        .filter(|(p, md)| md.is_dir() && older(p))
    {
        let label = format!("backup of {}", date_label(&path));
        backups.items.push(Item::new(path, label));
    }

    vec![
        (!installers.items.is_empty()).then_some(installers),
        (!downloads.items.is_empty()).then_some(downloads),
        (!backups.items.is_empty()).then_some(backups),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// Leftover app data, as told apart by the LaunchServices database.
/// Cheap candidate gathering first: only when something old and non-Apple is
/// actually found is the (slow) `lsregister -dump` queried at all.
pub fn leftovers_in(home: &Path) -> Option<Category> {
    let mut cat = Category::new(
        "stale:apps",
        Group::Stale,
        "Leftover app data",
        "Preferences (~/Library/Preferences) and containers (~/Library/Containers) of apps that LaunchServices \
            no longer knows about, untouched for 6+ months. Apple's own com.apple.* items are skipped.",
        "Moved to the Trash. If an app is actually reinstalled later, it re-creates its data.",
    );
    cat.default_on = false;
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    for (path, md) in children_of(&home.join("Library/Preferences")) {
        if !md.is_file() {
            continue;
        }
        let Some(id) = bundle_id(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), ".plist") else {
            continue;
        };
        if older(&path) {
            candidates.push((path, id));
        }
    }
    for (path, md) in children_of(&home.join("Library/Containers")) {
        if !md.is_dir() {
            continue;
        }
        let Some(id) = bundle_id(&path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(), "") else {
            continue;
        };
        if older(&path) {
            candidates.push((path, id));
        }
    }
    if candidates.is_empty() {
        return None; // Nothing old enough to even check.
    }
    let registered = registered_ids()?;
    if registered.is_empty() {
        return None; // LaunchServices unreadable: guessing would be worse than silence.
    }
    let registered: HashSet<String> = registered.into_iter().collect();
    for (path, id) in candidates {
        if registered.contains(&id) {
            continue;
        }
        // A vendor's helper plist (…Agent, …daemon, …Helper) belongs to installed software:
        // when anything else of the same vendor is registered, it stays.
        let vendor = id.split('.').take(2).collect::<Vec<&str>>().join(".");
        if registered.iter().any(|r| r.starts_with(&format!("{vendor}."))) {
            continue;
        }
        let label = format!("{id}, unused since {}", date_label(&path));
        cat.items.push(Item::new(path, label));
    }
    (!cat.items.is_empty()).then_some(cat)
}

/// IDs of the apps LaunchServices knows about, cached for 7 days:
/// `lsregister -dump` costs ~2 s (more under load), and the set changes rarely.
/// The cache is best effort: a fresh install inside the TTL window can be missing,
/// but that only matters for plists already untouched for 6 months.
pub fn registered_ids() -> Option<Vec<String>> {
    use std::io::Write;
    let cache = home().join(".cache/pcleaner/launchservices-ids.txt");
    if let Ok(text) = fs::read_to_string(&cache) {
        let mut lines = text.lines();
        let stamp: u64 = lines.next()?.parse().ok()?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
        if now.saturating_sub(stamp) < 7 * 24 * 60 * 60 && lines.clone().find(|l| !l.trim().is_empty()).is_some() {
            return Some(lines.map(str::to_string).collect());
        }
    }
    let out = run(
        &["/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
            "-dump"],
        std::time::Duration::from_secs(40),
    )?;
    // Older macOS writes `bundleid:` lines; newer ones use `appID:` / `identifier:`.
    let mut ids: HashSet<String> = HashSet::new();
    for l in out.lines() {
        for key in ["bundleid:", "appID:", "identifier:"] {
            if let Some(rest) = l.split(key).nth(1) {
                let id = rest.trim().trim_matches('"');
                // Only id-shaped values, never the placeholder variables.
                if id.contains('.') && !id.contains(' ') && !id.starts_with("$(") && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_') {
                    ids.insert(id.to_string());
                }
            }
        }
    }
    let list: Vec<String> = ids.into_iter().collect();
    if !list.is_empty() {
        if let Some(dir) = cache.parent() {
            let _ = fs::create_dir_all(dir);
        }
        if let Ok(mut file) = fs::File::create(&cache) {
            let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
            let _ = writeln!(file, "{stamp}");
            for id in &list {
                let _ = writeln!(file, "{id}");
            }
        }
    }
    Some(list)
}

fn bundle_id(name: &str, suffix: &str) -> Option<String> {
    let id = name.strip_suffix(suffix)?;
    // Container folders carry the id as their name; plists as name.plist.
    if !(!suffix.is_empty() || name.contains('.')) {
        return None;
    }
    let parts: Vec<&str> = id.split('.').collect();
    if parts.len() < 2 || parts.iter().any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')) {
        return None;
    }
    if id.contains("apple") {
        return None; // com.apple.*, systemgroup.com.apple.* — never ours to judge.
    }
    const SENSITIVE: &[&str] = &["keychain", "1password", "agilebits", "lastpass", "dashlane", "bitwarden", "keybase"];
    if SENSITIVE.iter().any(|k| id.to_lowercase().contains(k)) {
        return None;
    }
    Some(id.to_string())
}

/// Dependencies (node_modules, .venv…) of projects last touched 6+ months ago.
/// Source code is never included; the paths double as `projects:deps` items, and
/// the category is placed before Projects in the scan so it claims those paths.
pub fn project_deps(
    projects: &[FoundProject],
    artifacts: &[(PathBuf, usize)],
    sizes: &HashMap<PathBuf, u64>,
) -> Option<Category> {
    let _ = sizes;
    let mut by_project: HashMap<usize, Vec<PathBuf>> = HashMap::new();
    for (path, index) in artifacts {
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if DEPENDENCY_NAMES.contains(&name.as_str()) || FILE_ARTIFACTS.contains(&name.as_str()) {
            by_project.entry(*index).or_default().push(path.clone());
        }
    }
    let stale: Vec<(usize, Vec<PathBuf>)> = by_project
        .par_iter()
        .filter_map(|(index, deps)| {
            let project = &projects[*index];
            last_activity(project).filter(|age| *age >= STALE_SECS).map(|_| (*index, deps.clone()))
        })
        .collect();
    let mut cat = Category::new(
        "stale:project-deps",
        Group::Stale,
        "Dependencies of dormant projects",
        "Installed dependencies (node_modules, .venv, Pods…) inside projects whose last change is 6+ months old. \
            Source files, Git history and build output are never touched.",
        "Moved to the Trash. Reinstall later with npm install / uv sync / pod install before working on it again.",
    );
    cat.default_on = false;
    for (index, deps) in stale {
        let root = &projects[index].path;
        let name = root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        for dep in deps {
            let mut item = Item::new(dep, format!("{name}, untouched since {}", date_label(root)));
            item.project = Some(root.clone());
            cat.items.push(item);
        }
    }
    (!cat.items.is_empty()).then_some(cat)
}

/// Seconds since a project last changed: the newest commit, or newest directory entry.
fn last_activity(project: &FoundProject) -> Option<u64> {
    let now: u64 = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    if project.git {
        if let Some(out) = run(&["git", "-C", &project.path.to_string_lossy(), "log", "-1", "--format=%ct"], std::time::Duration::from_secs(3)) {
            let secs: i64 = out.trim().parse().unwrap_or(0);
            if secs > 0 {
                return Some(now.saturating_sub(secs.unsigned_abs()));
            }
        }
    }
    let mut newest = newest_mtime(&project.path)?;
    if let Ok(md) = fs::symlink_metadata(&project.path) {
        newest = newest.max(md.mtime());
    }
    Some(now.saturating_sub(newest.unsigned_abs()))
}

fn newest_mtime(dir: &Path) -> Option<i64> {
    children(dir).into_iter().filter_map(|p| fs::symlink_metadata(&p).ok().map(|md| md.mtime())).max()
}

/// Dead symlinks collected by the walk: removing them removes only the pointer.
pub fn broken_links(broken: &[PathBuf]) -> Option<Category> {
    let mut cat = Category::new(
        LINKS_KEY,
        Group::Stale,
        "Broken symlinks",
        "Symlinks whose target no longer exists, found anywhere in your home folder during the scan.",
        "Only the dead link is removed; nothing behind it can be lost.",
    );
    cat.default_on = false;
    cat.trash = false;
    cat.items = broken
        .iter()
        .map(|path| {
            let target = fs::read_link(path).map(|t| tilde_display(&t)).unwrap_or_default();
            Item::new(path.clone(), format!("points to {target}"))
        })
        .collect();
    (!cat.items.is_empty()).then_some(cat)
}

fn tilde_display(path: &Path) -> String {
    match path.strip_prefix(home()) {
        Ok(rel) => format!("~/{}", rel.display()),
        Err(_) => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, FileTimes};
    use std::time::{Duration, UNIX_EPOCH};

    fn fixture(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pcleaner-test-stale-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn age(path: &Path, secs: u64) {
        let f = fs::OpenOptions::new().read(true).open(path).unwrap();
        f.set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(secs))).unwrap();
    }

    #[test]
    fn dates_parse() {
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(date_of(1_749_900_000), "2025-06-14");
    }

    #[test]
    fn bundle_ids_are_strict() {
        assert_eq!(bundle_id("com.acme.tool.plist", ".plist").as_deref(), Some("com.acme.tool"));
        assert_eq!(bundle_id("com.acme.tool", ""), Some("com.acme.tool".to_string()));
        assert_eq!(bundle_id("com.apple.finder.plist", ".plist"), None, "Apple items stay out");
        assert_eq!(bundle_id("info.mybitwarden.plist", ".plist"), None, "password managers stay out");
        assert_eq!(bundle_id("plist", ".plist"), None);
        assert_eq!(bundle_id("com.bad!.plugin.plist", ".plist"), None);
    }

    #[test]
    fn installers_and_partial_files() {
        let home = fixture("installers");
        fs::create_dir_all(home.join("Downloads")).unwrap();
        fs::create_dir_all(home.join("Desktop")).unwrap();
        fs::write(home.join("Downloads/Setup.dmg"), "x").unwrap();
        fs::write(home.join("Downloads/still-downloading.zip.crdownload"), "x").unwrap();
        fs::write(home.join("Downloads/old notes.txt"), "x").unwrap();
        fs::write(home.join("Desktop/old.zip"), "x").unwrap();
        fs::create_dir_all(home.join("Library/Application Support/MobileSync/Backup/dev-uuid")).unwrap();
        fs::write(home.join("Library/Application Support/MobileSync/Backup/dev-uuid/x"), "x").unwrap();
        let now: u64 = std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        for rel in [
            "Downloads/Setup.dmg",
            "Downloads/still-downloading.zip.crdownload",
            "Downloads/old notes.txt",
            "Desktop/old.zip",
            "Library/Application Support/MobileSync/Backup/dev-uuid",
        ] {
            age(&home.join(rel), STALE_SECS + 100);
        }
        fs::File::open(home.join("Library/Application Support/MobileSync/Backup/dev-uuid"))
            .unwrap()
            .set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(now - STALE_SECS - 100)))
            .unwrap();
        let cats = basic_in(&home);
        let keys: Vec<&str> = cats.iter().map(|c| c.key.as_str()).collect();
        assert!(keys.contains(&"stale:installers"));
        assert!(keys.contains(&"stale:downloads"));
        assert!(keys.contains(&"stale:ios"));
        let installers = cats.iter().find(|c| c.key == "stale:installers").unwrap();
        let names: Vec<String> = installers.items.iter().map(|i| tilde_display(&i.path)).collect();
        assert!(names.iter().any(|n| n.ends_with("Downloads/Setup.dmg")));
        assert!(names.iter().any(|n| n.ends_with("Desktop/old.zip")));
        assert!(!names.iter().any(|n| n.contains("crdownload")));
        let dl = cats.iter().find(|c| c.key == "stale:downloads").unwrap();
        assert!(
            !dl.items.iter().any(|i| i.path.to_string_lossy().contains("Setup.dmg")),
            "installers claimed first, downloads skips the duplicate"
        );
        fs::remove_dir_all(home).unwrap();
    }
}
