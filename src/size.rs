//! Parallel "allocated size" of files and folders (like `du`, but on every core).

use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::fs::{self, Metadata};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Hard-linked files are counted once (pnpm, uv and Xcode use hard links a lot).
#[derive(Default)]
pub struct Links(Mutex<HashSet<(u64, u64)>>);

impl Links {
    pub fn first(&self, md: &Metadata) -> bool {
        if md.is_dir() || md.nlink() <= 1 {
            return true;
        }
        self.0.lock().unwrap().insert((md.dev(), md.ino()))
    }
}

pub fn allocated(md: &Metadata) -> u64 {
    md.blocks() * 512
}

pub fn size_of(path: &Path) -> u64 {
    let links = Links::default();
    size_with(path, &links)
}

pub fn size_with(path: &Path, links: &Links) -> u64 {
    let Ok(md) = fs::symlink_metadata(path) else { return 0 };
    if !md.is_dir() {
        return if links.first(&md) { allocated(&md) } else { 0 };
    }
    allocated(&md) + dir_size(path, md.dev(), links)
}

fn dir_size(path: &Path, dev: u64, links: &Links) -> u64 {
    let Ok(entries) = fs::read_dir(path) else { return 0 };
    let mut total = 0;
    let mut dirs = Vec::new();
    for entry in entries.flatten() {
        // DirEntry::metadata does not follow symlinks.
        let Ok(md) = entry.metadata() else { continue };
        if md.is_dir() {
            if md.dev() == dev {
                total += allocated(&md);
                dirs.push(entry.path());
            }
        } else if links.first(&md) {
            total += allocated(&md);
        }
    }
    total + dirs.par_iter().map(|d| dir_size(d, dev, links)).sum::<u64>()
}

/// Sizes of many separate paths, measured in parallel (each standalone).
pub fn sizes_of(paths: &[PathBuf]) -> HashMap<PathBuf, u64> {
    paths.par_iter().map(|p| (p.clone(), size_of(p))).collect()
}
