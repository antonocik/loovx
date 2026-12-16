//! Encrypted vault: files are moved out of place, XORed with a keystream derived
//! from a local key, and tagged with their original path so they can be restored.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use crate::sha256;

const MAGIC: &[u8; 4] = b"LGQ1";
const KEY_FILE: &str = "key.bin";

#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub original: PathBuf,
    pub rule: String,
    pub size: u64,
    pub sha256: String,
    pub path: PathBuf,
}

pub struct Vault {
    root: PathBuf,
}

impl Vault {
    pub fn open(root: impl Into<PathBuf>) -> io::Result<Vault> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        let vault = Vault { root };
        vault.key()?;
        Ok(vault)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn key(&self) -> io::Result<[u8; sha256::LEN]> {
        let path = self.root.join(KEY_FILE);
        if let Ok(mut file) = File::open(&path) {
            let mut key = [0u8; sha256::LEN];
            file.read_exact(&mut key)?;
            return Ok(key);
        }
        let seed = format!(
            "{}:{}:{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|value| value.as_nanos())
                .unwrap_or(0),
            self.root
        );
        let key = sha256::digest(seed.as_bytes());
        let mut file = File::create(&path)?;
        file.write_all(&key)?;
        restrict(&path)?;
        Ok(key)
    }

    fn keystream(key: &[u8; sha256::LEN], length: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(length + sha256::LEN);
        let mut counter = 0u64;
        while out.len() < length {
            let mut block = Vec::with_capacity(sha256::LEN + 8);
            block.extend_from_slice(key);
            block.extend_from_slice(&counter.to_le_bytes());
            out.extend_from_slice(&sha256::digest(&block));
            counter += 1;
        }
        out.truncate(length);
        out
    }

    pub fn store(&self, path: &Path, rule: &str, data: &[u8]) -> io::Result<Entry> {
        let key = self.key()?;
        let digest = sha256::digest(data);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        let id = sha256::hex(&sha256::digest(
            format!("{}:{stamp}", path.display()).as_bytes(),
        ))[..16]
            .to_string();
        let entry_path = self.root.join(format!("{id}.q"));
        let original = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        // canonicalize adds a \\?\ verbatim prefix on Windows; drop it so the
        // stored path is the one a user would recognise.
        let original = PathBuf::from(original.to_string_lossy().trim_start_matches(r"\\?\"));

        let stream = Self::keystream(&key, data.len());
        let cipher: Vec<u8> = data
            .iter()
            .zip(stream)
            .map(|(byte, mask)| byte ^ mask)
            .collect();

        let mut file = File::create(&entry_path)?;
        file.write_all(MAGIC)?;
        write_string(&mut file, rule)?;
        write_string(&mut file, &original.to_string_lossy())?;
        file.write_all(&(data.len() as u64).to_le_bytes())?;
        file.write_all(&digest)?;
        file.write_all(&cipher)?;
        file.sync_all()?;
        drop(file);
        Ok(Entry {
            id,
            original,
            rule: rule.to_string(),
            size: data.len() as u64,
            sha256: sha256::hex(&digest),
            path: entry_path,
        })
    }

    pub fn read(&self, id: &str) -> io::Result<(Entry, Vec<u8>)> {
        let path = self.root.join(format!("{id}.q"));
        let mut file = File::open(&path)?;
        let mut magic = [0u8; 4];
        file.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "not a quarantine entry",
            ));
        }
        let rule = read_string(&mut file)?;
        let original = PathBuf::from(read_string(&mut file)?);
        let mut size = [0u8; 8];
        file.read_exact(&mut size)?;
        let mut digest = [0u8; sha256::LEN];
        file.read_exact(&mut digest)?;
        let mut cipher = Vec::new();
        file.read_to_end(&mut cipher)?;
        let key = self.key()?;
        let stream = Self::keystream(&key, cipher.len());
        let data: Vec<u8> = cipher
            .iter()
            .zip(stream)
            .map(|(byte, mask)| byte ^ mask)
            .collect();
        Ok((
            Entry {
                id: id.to_string(),
                original,
                rule,
                size: u64::from_le_bytes(size),
                sha256: sha256::hex(&digest),
                path,
            },
            data,
        ))
    }

    pub fn list(&self) -> io::Result<Vec<Entry>> {
        let mut entries = Vec::new();
        for item in fs::read_dir(&self.root)? {
            let item = item?;
            let path = item.path();
            if path.extension().map(|ext| ext != "q").unwrap_or(true) {
                continue;
            }
            let Some(id) = path.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            if let Ok((entry, _)) = self.read(id) {
                entries.push(entry);
            }
        }
        entries.sort_by(|left, right| left.id.cmp(&right.id));
        Ok(entries)
    }

    pub fn restore(&self, id: &str, destination: Option<&Path>) -> io::Result<PathBuf> {
        let (entry, data) = self.read(id)?;
        let target = destination
            .map(|path| path.to_path_buf())
            .unwrap_or(entry.original.clone());
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&target, &data)?;
        fs::remove_file(&entry.path)?;
        Ok(target)
    }

    pub fn delete(&self, id: &str) -> io::Result<()> {
        fs::remove_file(self.root.join(format!("{id}.q")))
    }
}

fn write_string(file: &mut File, value: &str) -> io::Result<()> {
    let bytes = value.as_bytes();
    file.write_all(&(bytes.len() as u32).to_le_bytes())?;
    file.write_all(bytes)
}

fn read_string(file: &mut File) -> io::Result<String> {
    let mut length = [0u8; 4];
    file.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    if length > 1 << 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "string too long",
        ));
    }
    let mut buffer = vec![0u8; length];
    file.read_exact(&mut buffer)?;
    String::from_utf8(buffer).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not utf-8"))
}

#[cfg(unix)]
fn restrict(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
}

#[cfg(not(unix))]
fn restrict(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let path =
            std::env::temp_dir().join(format!("loovguard-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("scratch dir");
        path
    }

    #[test]
    fn round_trip_restores_the_same_bytes() {
        let dir = scratch("vault");
        let payload = b"payload with a marker inside".to_vec();
        let source = dir.join("sample.bin");
        fs::write(&source, &payload).expect("write sample");

        let vault = Vault::open(dir.join("vault")).expect("open vault");
        let entry = vault.store(&source, "Demo.Rule", &payload).expect("store");
        assert_eq!(entry.size, payload.len() as u64);
        assert!(entry.path.exists());

        let stored = fs::read(&entry.path).expect("read entry");
        assert!(!stored.windows(6).any(|window| window == b"marker"));

        let restored = vault
            .restore(&entry.id, Some(&dir.join("restored.bin")))
            .expect("restore");
        assert_eq!(fs::read(&restored).expect("read restored"), payload);
        assert!(vault.list().expect("list").is_empty());
    }

    #[test]
    fn list_reports_entries() {
        let dir = scratch("list");
        let source = dir.join("a.bin");
        fs::write(&source, b"abc").expect("write");
        let vault = Vault::open(dir.join("vault")).expect("open");
        let entry = vault.store(&source, "Demo.A", b"abc").expect("store");
        let listed = vault.list().expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].id, entry.id);
        assert_eq!(listed[0].rule, "Demo.A");
        assert_eq!(listed[0].sha256, sha256::hex(&sha256::digest(b"abc")));
    }

    #[test]
    fn delete_removes_the_entry() {
        let dir = scratch("delete");
        let source = dir.join("b.bin");
        fs::write(&source, b"zzz").expect("write");
        let vault = Vault::open(dir.join("vault")).expect("open");
        let entry = vault.store(&source, "Demo.B", b"zzz").expect("store");
        vault.delete(&entry.id).expect("delete");
        assert!(vault.list().expect("list").is_empty());
    }
}
