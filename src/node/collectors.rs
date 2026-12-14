//! Core log tailing for authentication-failure counters.

use std::collections::hash_map::DefaultHasher;
use std::fs::{File, metadata};
use std::hash::{Hash, Hasher};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

pub struct LogTail {
    path: PathBuf,
    offset: u64,
    fingerprint: u64,
    patterns: Vec<&'static str>,
    count_all: bool,
}

impl LogTail {
    /// Start at the current end so a restart does not replay old failures.
    pub fn new(path: PathBuf, patterns: Vec<&'static str>) -> Self {
        let offset = metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let fingerprint = fingerprint_before(&path, offset);
        Self {
            path,
            offset,
            fingerprint,
            patterns,
            count_all: false,
        }
    }

    /// Count every appended line, for access logs.
    pub fn count_all(path: PathBuf) -> Self {
        let offset = metadata(&path).map(|meta| meta.len()).unwrap_or(0);
        let fingerprint = fingerprint_before(&path, offset);
        Self {
            path,
            offset,
            fingerprint,
            patterns: Vec::new(),
            count_all: true,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return how many newly appended lines match any pattern.
    pub fn scan(&mut self) -> u64 {
        let Ok(length) = metadata(&self.path).map(|meta| meta.len()) else {
            return 0;
        };
        let current_fingerprint = fingerprint_before(&self.path, self.offset);
        if length < self.offset || (self.offset > 0 && current_fingerprint != self.fingerprint) {
            self.offset = 0;
        }
        if length == self.offset {
            self.fingerprint = fingerprint_before(&self.path, self.offset);
            return 0;
        }
        let start = self.offset;
        let Ok(mut file) = File::open(&self.path) else {
            return 0;
        };
        if file.seek(SeekFrom::Start(start)).is_err() {
            return 0;
        }
        let mut bytes = Vec::new();
        if file.read_to_end(&mut bytes).is_err() {
            return 0;
        }
        let consumed = bytes
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map(|index| index + 1)
            .unwrap_or(0);
        if consumed == 0 {
            return 0;
        }
        self.offset = start.saturating_add(consumed as u64);
        self.fingerprint = fingerprint_before(&self.path, self.offset);
        let text = String::from_utf8_lossy(&bytes[..consumed]);
        let count = if self.count_all {
            text.lines().count()
        } else {
            text.lines()
                .filter(|line| {
                    let lower = line.to_ascii_lowercase();
                    self.patterns.iter().any(|pattern| lower.contains(pattern))
                })
                .count()
        };
        count.try_into().unwrap_or(u64::MAX)
    }
}

fn fingerprint_before(path: &Path, offset: u64) -> u64 {
    if offset == 0 {
        return 0;
    }
    let Ok(mut file) = File::open(path) else {
        return 0;
    };
    let start = offset.saturating_sub(64);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return 0;
    }
    let want = usize::try_from(offset - start).unwrap_or(64);
    let mut prefix = vec![0u8; want];
    if file.read_exact(&mut prefix).is_err() {
        return 0;
    }
    let mut hasher = DefaultHasher::new();
    prefix.hash(&mut hasher);
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn counts_only_new_matching_lines() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.log");
        let mut file = File::create(&path).unwrap();
        writeln!(file, "old AUTH_FAILED").unwrap();
        drop(file);

        let mut tail = LogTail::new(path.clone(), vec!["auth_failed"]);
        assert_eq!(tail.scan(), 0);

        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "AUTH_FAILED bad password").unwrap();
        writeln!(file, "normal line").unwrap();
        writeln!(file, "auth_failed again").unwrap();
        drop(file);
        assert_eq!(tail.scan(), 2);
        assert_eq!(tail.scan(), 0);
    }

    #[test]
    fn count_all_counts_every_appended_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let mut file = File::create(&path).unwrap();
        writeln!(file, "old line").unwrap();
        drop(file);
        let mut tail = LogTail::count_all(path.clone());
        assert_eq!(tail.scan(), 0);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "one").unwrap();
        writeln!(file, "two").unwrap();
        drop(file);
        assert_eq!(tail.scan(), 2);
    }

    #[test]
    fn partial_lines_wait_for_a_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        File::create(&path).unwrap();
        let mut tail = LogTail::count_all(path.clone());
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        write!(file, "one\npart").unwrap();
        drop(file);
        assert_eq!(tail.scan(), 1);
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "ial").unwrap();
        drop(file);
        assert_eq!(tail.scan(), 1);
    }

    #[test]
    fn handles_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("core.log");
        let mut file = File::create(&path).unwrap();
        writeln!(file, "AUTH_FAILED").unwrap();
        drop(file);
        let mut tail = LogTail::new(path.clone(), vec!["auth_failed"]);
        assert_eq!(tail.scan(), 0);

        let mut file = File::create(&path).unwrap();
        writeln!(file, "AUTH_FAILED after rotation").unwrap();
        drop(file);
        assert_eq!(tail.scan(), 1);
    }
}
