//! One parallel pass over the home folder: finds projects and their generated
//! folders, and measures every size the rest of the scan needs.

use crate::size::{allocated, Links};
use crate::util::home;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// Files that make a folder a project (besides a `.git` folder).
pub const MANIFESTS: &[&str] = &[
    "package.json", "pyproject.toml", "setup.py", "requirements.txt", "Cargo.toml", "go.mod",
    "project.godot", "Package.swift", "pubspec.yaml", "build.gradle", "build.gradle.kts",
    "settings.gradle", "settings.gradle.kts", "pom.xml", "Gemfile", "composer.json", "mix.exs",
    "Podfile", "deno.json", "bun.lockb", "CMakeLists.txt", "platformio.ini",
];

/// Generated folders inside projects. Dependencies first, then build output and caches.
pub const DEPENDENCY_NAMES: &[&str] =
    &["node_modules", ".venv", "venv", "Pods", "bower_components", "elm-stuff", ".terraform", ".dart_tool"];
pub const BUILD_NAMES: &[&str] = &[
    ".next", ".nuxt", ".svelte-kit", ".turbo", ".parcel-cache", ".angular", ".expo", ".vite",
    "__pycache__", ".pytest_cache", ".ruff_cache", ".mypy_cache", ".tox", ".nox", ".gradle",
    ".build", "DerivedData", ".pio", "target", "build", "dist", "out", "coverage", ".cache",
];
pub const FILE_ARTIFACTS: &[&str] = &[".pnp.cjs", ".pnp.js"];

pub fn is_artifact_name(name: &str) -> bool {
    DEPENDENCY_NAMES.contains(&name) || BUILD_NAMES.contains(&name) || FILE_ARTIFACTS.contains(&name)
}

#[derive(Default)]
pub struct Progress {
    pub dirs: AtomicU64,
    pub files: AtomicU64,
    pub bytes: AtomicU64,
    pub phase: Mutex<&'static str>,
}

impl Progress {
    pub fn set_phase(&self, phase: &'static str) {
        *self.phase.lock().unwrap() = phase;
    }
}

#[derive(Debug, Clone)]
pub struct FoundProject {
    pub path: PathBuf,
    pub git: bool,
}

pub struct WalkResult {
    pub projects: Vec<FoundProject>,
    /// (artifact path, index into projects)
    pub artifacts: Vec<(PathBuf, usize)>,
    /// Sizes of every project, artifact and wanted path that the walk reached.
    pub sizes: HashMap<PathBuf, u64>,
    pub total: u64,
    /// Size of the home folder (= total when only home was walked).
    pub home_total: u64,
    /// Every folder and file of at least USAGE_MIN bytes: path → (size, is folder).
    pub usage: HashMap<PathBuf, (u64, bool)>,
    /// Symlinks whose target no longer exists (the stale cleanup removes them).
    pub broken: Vec<PathBuf>,
}

/// Smallest folder or file the disk-usage view lists on its own.
pub const USAGE_MIN: u64 = 8 * 1024 * 1024;

struct Shared<'a> {
    fda: bool,
    home: PathBuf,
    usage: Mutex<HashMap<PathBuf, (u64, bool)>>,
    wanted: &'a HashSet<PathBuf>,
    skip: HashSet<PathBuf>,
    library: PathBuf,
    links: Links,
    sizes: Mutex<HashMap<PathBuf, u64>>,
    projects: Mutex<Vec<FoundProject>>,
    artifacts: Mutex<Vec<(PathBuf, usize)>>,
    broken: Mutex<Vec<PathBuf>>,
    progress: &'a Progress,
}

/// Places the walk must not enter: cloud drives (would download files), privacy-protected
/// app data (would trigger macOS permission prompts) and the Trash.
pub fn skipped_places() -> HashSet<PathBuf> {
    let home = home();
    let lib = home.join("Library");
    if crate::util::full_disk_access() {
        // Everything can be read without prompts; only skip cloud drives (reading
        // placeholders would download them).
        return [lib.join("CloudStorage"), lib.join("Mobile Documents")].into_iter().collect();
    }
    let mut skip: HashSet<PathBuf> = [
        "CloudStorage", "Mobile Documents", "Containers", "Group Containers", "Mail", "Messages",
        "Safari", "Cookies", "Calendars", "Reminders", "HomeKit", "IdentityServices", "Accounts",
        "Suggestions", "Biome", "Daemon Containers", "Photos", "Metadata/CoreSpotlight",
        "Application Support/AddressBook", "Application Support/CallHistoryDB",
        "Application Support/com.apple.TCC", "Application Support/MobileSync",
        "Application Support/Knowledge", "Application Support/FileProvider",
    ]
    .iter()
    .map(|p| lib.join(p))
    .collect();
    skip.insert(home.join(".Trash"));
    skip.insert(home.join("Pictures/Photos Library.photoslibrary"));
    skip
}

/// Extra places a full-disk walk skips: other volumes and mounts, and the
/// `/System/Volumes` mirror of the data volume (it would count everything twice).
const FULL_DISK_SKIPS: &[&str] = &["/System/Volumes", "/Volumes", "/dev", "/home", "/net", "/Network", "/cores"];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn walk_reports_dangling_symlinks() {
        let home = std::env::temp_dir().join(format!("pcleaner-test-walk-{}", std::process::id()));
        let _ = fs::remove_dir_all(&home);
        fs::create_dir_all(home.join("sub/deep")).unwrap();
        fs::write(home.join("sub/real"), "x").unwrap();
        fs::write(home.join("sub/deep/real2"), "x").unwrap();
        std::os::unix::fs::symlink("/nonexistent-nowhere", home.join("dead-link")).unwrap();
        std::os::unix::fs::symlink(home.join("sub/real"), home.join("good-link")).unwrap();
        std::os::unix::fs::symlink("/nonexistent", home.join("sub/deep/also-dead")).unwrap();
        let progress = Progress::default();
        let result = walk_tree(&home, false, &HashSet::new(), &progress, &|_, _, _| {});
        let got: Vec<&Path> = result.broken.iter().map(|p| p.as_path()).collect();
        assert_eq!(result.broken.len(), 2, "both dead links are found, the good one is not: {got:?}");
        fs::remove_dir_all(home).unwrap();
    }
}

/// Called while the walk runs with the projects and generated folders found so far
/// (and the sizes of those already measured).
pub type Snapshot<'a> = &'a (dyn Fn(&[FoundProject], &[(PathBuf, usize)], &HashMap<PathBuf, u64>) + Sync);

/// Walk `root`: the home folder, or with `full` the whole startup disk (system and data).
pub fn walk_tree(root: &Path, full: bool, wanted: &HashSet<PathBuf>, progress: &Progress, snapshot: Snapshot) -> WalkResult {
    let home = home();
    let mut skip = skipped_places();
    if full {
        skip.extend(FULL_DISK_SKIPS.iter().map(PathBuf::from));
    }
    let root = if full { PathBuf::from("/") } else { root.to_path_buf() };
    let shared = Shared {
        fda: crate::util::full_disk_access(),
        home: home.clone(),
        usage: Mutex::new(HashMap::new()),
        wanted,
        skip,
        library: home.join("Library"),
        links: Links::default(),
        sizes: Mutex::new(HashMap::new()),
        projects: Mutex::new(Vec::new()),
        artifacts: Mutex::new(Vec::new()),
        broken: Mutex::new(Vec::new()),
        progress,
    };
    let dev = fs::symlink_metadata(&home).map(|m| m.dev()).unwrap_or(0);
    let done = std::sync::atomic::AtomicBool::new(false);
    let total = std::thread::scope(|scope| {
        scope.spawn(|| {
            let mut seen = (usize::MAX, usize::MAX);
            let mut tick = 0;
            while !done.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(50));
                tick += 1;
                if tick % 8 != 0 {
                    continue;
                }
                let artifacts = shared.artifacts.lock().unwrap().clone();
                let sizes = shared.sizes.lock().unwrap().clone();
                if (artifacts.len(), sizes.len()) != seen {
                    seen = (artifacts.len(), sizes.len());
                    let projects = shared.projects.lock().unwrap().clone();
                    snapshot(&projects, &artifacts, &sizes);
                }
            }
        });
        let total = walk(&root, dev, None, !full, &shared);
        done.store(true, Ordering::Relaxed);
        total
    });
    let mut usage = shared.usage.into_inner().unwrap();
    usage.insert(root, (total, true));
    let sizes = shared.sizes.into_inner().unwrap();
    let home_total = if full { sizes.get(&home).copied().unwrap_or(0) } else { total };
    WalkResult {
        projects: shared.projects.into_inner().unwrap(),
        artifacts: shared.artifacts.into_inner().unwrap(),
        broken: shared.broken.into_inner().unwrap(),
        sizes,
        total,
        home_total,
        usage,
    }
}

fn walk(dir: &Path, dev: u64, project: Option<usize>, classify: bool, sh: &Shared) -> u64 {
    let Ok(read) = fs::read_dir(dir) else { return 0 };
    let entries: Vec<(OsString, PathBuf, Metadata)> = read
        .flatten()
        .filter_map(|e| {
            let md = e.metadata().ok()?;
            Some((e.file_name(), e.path(), md))
        })
        .collect();
    sh.progress.dirs.fetch_add(1, Ordering::Relaxed);

    let mut project = project;
    let mut is_root = false;
    if classify {
        let git = entries.iter().any(|(n, _, _)| n == ".git");
        let manifest = entries
            .iter()
            .any(|(n, _, md)| !md.is_dir() && n.to_str().is_some_and(|n| MANIFESTS.contains(&n)));
        if git || (project.is_none() && manifest) {
            let mut projects = sh.projects.lock().unwrap();
            projects.push(FoundProject { path: dir.to_path_buf(), git });
            project = Some(projects.len() - 1);
            is_root = true;
        }
    }

    let mut total = 0;
    let mut subdirs = Vec::new();
    for (name, path, md) in entries {
        let name = name.to_string_lossy();
        if md.is_dir() {
            if md.dev() != dev || sh.skip.contains(&path) || (!sh.fda && name.ends_with(".photoslibrary")) {
                continue;
            }
            total += allocated(&md);
            let artifact = classify && project.is_some() && is_artifact_name(&name) && !FILE_ARTIFACTS.contains(&&*name);
            if artifact {
                sh.artifacts.lock().unwrap().push((path.clone(), project.unwrap()));
            }
            let child_classify = (classify
                && !artifact
                && !name.starts_with('.')
                && path != sh.library
                && !name.ends_with(".app"))
                || path == sh.home;
            subdirs.push((path, child_classify, artifact));
        } else {
            if !sh.links.first(&md) {
                continue;
            }
            // A dangling symlink: remember it for the stale cleanup (removes the pointer only).
            if md.is_symlink() && fs::metadata(&path).is_err() {
                sh.broken.lock().unwrap().push(path.clone());
            }
            let size = allocated(&md);
            total += size;
            sh.progress.files.fetch_add(1, Ordering::Relaxed);
            sh.progress.bytes.fetch_add(size, Ordering::Relaxed);
            let file_artifact = classify && project.is_some() && FILE_ARTIFACTS.contains(&&*name);
            if file_artifact {
                sh.artifacts.lock().unwrap().push((path.clone(), project.unwrap()));
            }
            if size >= USAGE_MIN {
                sh.usage.lock().unwrap().insert(path.clone(), (size, false));
            }
            if file_artifact || sh.wanted.contains(&path) {
                sh.sizes.lock().unwrap().insert(path, size);
            }
        }
    }

    let below: u64 = subdirs
        .into_par_iter()
        .map(|(path, child_classify, artifact)| {
            let size = walk(&path, dev, project, child_classify, sh);
            if size >= USAGE_MIN {
                sh.usage.lock().unwrap().insert(path.clone(), (size, true));
            }
            if artifact || sh.wanted.contains(&path) || path == sh.home {
                sh.sizes.lock().unwrap().insert(path, size);
            }
            size
        })
        .sum();
    let total = total + below;
    if is_root {
        sh.sizes.lock().unwrap().insert(dir.to_path_buf(), total);
    }
    total
}
