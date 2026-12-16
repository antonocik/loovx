//! Folder monitor: rescans directories on an interval and quarantines anything
//! that a rule claims. This is a userspace watcher, not a filesystem filter.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::quarantine::Vault;
use crate::rules::RuleSet;
use crate::scan::{scan_path, Options};

#[derive(Clone, Copy, PartialEq)]
pub struct Seen {
    size: u64,
    modified: Option<SystemTime>,
}

pub struct Settings {
    pub options: Options,
    pub quiet: bool,
}

/// One pass over every watched root. Returns the number of findings.
pub fn sweep(
    roots: &[PathBuf],
    rules: &RuleSet,
    vault: &Vault,
    settings: &Settings,
    seen: &mut HashMap<PathBuf, Seen>,
) -> usize {
    let mut options = settings.options.clone();
    options.skip.push(vault.root().to_path_buf());
    options.quarantine = true;

    let mut found = 0;
    for root in roots {
        for path in walk(root, &options) {
            let metadata = match fs::metadata(&path) {
                Ok(metadata) => metadata,
                Err(_) => continue,
            };
            let stamp = Seen {
                size: metadata.len(),
                modified: metadata.modified().ok(),
            };
            if seen.get(&path) == Some(&stamp) {
                continue;
            }
            seen.insert(path.clone(), stamp);
            let report = scan_path(&path, rules, &options, Some(vault));
            for finding in &report.findings {
                found += 1;
                if !settings.quiet {
                    println!(
                        "detected {}  {}  sha256 {}  quarantined {}",
                        finding.rule,
                        finding.path.display(),
                        finding.sha256,
                        finding.quarantined.clone().unwrap_or_else(|| "-".into())
                    );
                }
            }
            for error in report.errors {
                if !settings.quiet {
                    eprintln!("error {error}");
                }
            }
        }
    }
    // Forget files that disappeared so the table does not grow without bound.
    seen.retain(|path, _| path.exists());
    found
}

fn walk(root: &Path, options: &Options) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    let skip: Vec<PathBuf> = options
        .skip
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect();
    while let Some(current) = stack.pop() {
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        if metadata.is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            if let Ok(real) = current.canonicalize() {
                if skip.contains(&real) {
                    continue;
                }
            }
            if let Ok(entries) = fs::read_dir(&current) {
                for entry in entries.flatten() {
                    stack.push(entry.path());
                }
            }
            continue;
        }
        if metadata.is_file() && metadata.len() <= options.max_read {
            files.push(current);
        }
    }
    files
}
