//! Directory walk and verdicts.

use std::fs;
use std::path::{Path, PathBuf};

use crate::quarantine::Vault;
use crate::rules::RuleSet;
use crate::sha256;

pub const DEFAULT_MAX_READ: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Options {
    pub max_read: u64,
    pub skip: Vec<PathBuf>,
    pub quarantine: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            max_read: DEFAULT_MAX_READ,
            skip: Vec::new(),
            quarantine: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub path: PathBuf,
    pub rule: String,
    pub size: u64,
    pub sha256: String,
    pub quarantined: Option<String>,
}

#[derive(Debug, Default)]
pub struct Report {
    pub scanned: u64,
    pub skipped: u64,
    pub findings: Vec<Finding>,
    pub errors: Vec<String>,
    pub bytes: u64,
}

impl Report {
    pub fn extend(&mut self, other: Report) {
        self.scanned += other.scanned;
        self.skipped += other.skipped;
        self.bytes += other.bytes;
        self.findings.extend(other.findings);
        self.errors.extend(other.errors);
    }
}

pub fn scan_path(root: &Path, rules: &RuleSet, options: &Options, vault: Option<&Vault>) -> Report {
    let mut report = Report::default();
    let mut stack = vec![root.to_path_buf()];
    let skip: Vec<PathBuf> = options
        .skip
        .iter()
        .filter_map(|path| path.canonicalize().ok())
        .collect();

    while let Some(current) = stack.pop() {
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) => {
                report
                    .errors
                    .push(format!("{}: {error}", current.display()));
                continue;
            }
        };
        if metadata.is_symlink() {
            continue;
        }
        if metadata.is_dir() {
            match current.canonicalize() {
                Ok(real) if skip.contains(&real) => continue,
                Err(_) => continue,
                _ => {}
            }
            match fs::read_dir(&current) {
                Ok(entries) => {
                    for entry in entries.flatten() {
                        stack.push(entry.path());
                    }
                }
                Err(error) => report
                    .errors
                    .push(format!("{}: {error}", current.display())),
            }
            continue;
        }
        if !metadata.is_file() {
            continue;
        }
        if metadata.len() > options.max_read {
            report.skipped += 1;
            continue;
        }
        let data = match fs::read(&current) {
            Ok(data) => data,
            Err(error) => {
                report
                    .errors
                    .push(format!("{}: {error}", current.display()));
                continue;
            }
        };
        report.scanned += 1;
        report.bytes += data.len() as u64;
        let digest = sha256::digest(&data);
        let name = current
            .file_name()
            .map(|value| value.to_string_lossy().to_string())
            .unwrap_or_default();
        let Some(rule) = rules.verdict(&name, metadata.len(), &digest, &data) else {
            continue;
        };
        let mut quarantined = None;
        if options.quarantine {
            if let Some(vault) = vault {
                match vault.store(&current, &rule.name, &data) {
                    Ok(entry) => {
                        let _ = fs::remove_file(&current);
                        quarantined = Some(entry.id);
                    }
                    Err(error) => report
                        .errors
                        .push(format!("quarantine {}: {error}", current.display())),
                }
            }
        }
        report.findings.push(Finding {
            path: current,
            rule: rule.name.clone(),
            size: metadata.len(),
            sha256: sha256::hex(&digest),
            quarantined,
        });
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleSet;

    fn scratch(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("loovguard-scan-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("nested")).expect("scratch");
        path
    }

    fn rules() -> RuleSet {
        RuleSet::parse("[Marker]\npattern = 4c 4f 4f 56 47 55 41 52 44\n").expect("rules")
    }

    #[test]
    fn finds_marked_file_in_a_nested_directory() {
        let dir = scratch("find");
        fs::write(dir.join("nested").join("bad.bin"), b"xxLOOVGUARDxx").expect("write");
        fs::write(dir.join("good.bin"), b"harmless").expect("write");

        let report = scan_path(&dir, &rules(), &Options::default(), None);
        assert_eq!(report.scanned, 2);
        assert_eq!(report.findings.len(), 1);
        assert!(report.findings[0].path.ends_with("bad.bin"));
        assert_eq!(report.findings[0].rule, "Marker");
    }

    #[test]
    fn quarantine_moves_the_file_out_of_place() {
        let dir = scratch("quarantine");
        let bad = dir.join("bad.bin");
        fs::write(&bad, b"LOOVGUARD").expect("write");
        let vault = crate::quarantine::Vault::open(dir.join("vault")).expect("vault");
        let options = Options {
            quarantine: true,
            skip: vec![vault.root().to_path_buf()],
            ..Options::default()
        };

        let report = scan_path(&dir, &rules(), &options, Some(&vault));
        assert_eq!(report.findings.len(), 1);
        assert!(report.findings[0].quarantined.is_some());
        assert!(!bad.exists(), "original should be gone");
        assert_eq!(vault.list().expect("list").len(), 1);
    }

    #[test]
    fn large_files_are_skipped_not_read() {
        let dir = scratch("large");
        fs::write(dir.join("big.bin"), vec![0u8; 4096]).expect("write");
        let options = Options {
            max_read: 1024,
            ..Options::default()
        };
        let report = scan_path(&dir, &rules(), &options, None);
        assert_eq!(report.scanned, 0);
        assert_eq!(report.skipped, 1);
    }

    #[test]
    fn vault_directory_is_not_scanned_again() {
        let dir = scratch("skipvault");
        fs::write(dir.join("bad.bin"), b"LOOVGUARD").expect("write");
        let vault = crate::quarantine::Vault::open(dir.join("vault")).expect("vault");
        let options = Options {
            quarantine: true,
            skip: vec![vault.root().to_path_buf()],
            ..Options::default()
        };
        let first = scan_path(&dir, &rules(), &options, Some(&vault));
        assert_eq!(first.findings.len(), 1);
        let second = scan_path(&dir, &rules(), &options, Some(&vault));
        assert_eq!(second.findings.len(), 0);
    }
}
