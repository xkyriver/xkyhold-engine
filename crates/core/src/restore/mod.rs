//! Restore (FORMAT-v2.md 6, FORMAT-v2-windows.md 5). Writing to disk is
//! per platform; options, the report and lookups are shared.

use std::sync::atomic::AtomicBool;

use crate::destination::Destination;
use crate::repo::Repository;
use crate::tree::{Entry, EntryKind};
use crate::{Error, Result};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::restore;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::restore;

/// What to do when an item already exists in the target folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Conflict {
    Skip,
    Replace,
    /// Restore next to it, as "name (restored)".
    KeepBoth,
}

pub struct RestoreOptions<'a> {
    pub conflict: Conflict,
    pub cancel: Option<&'a AtomicBool>,
}

impl Default for RestoreOptions<'_> {
    fn default() -> Self {
        Self { conflict: Conflict::KeepBoth, cancel: None }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreReport {
    pub files: u64,
    pub bytes: u64,
    pub folders: u64,
    pub symlinks: u64,
    /// Mount points recreated as empty folders.
    pub mounts: u64,
    /// Entries with a name that cannot be created safely.
    pub bad_names: u64,
    /// Entries of a type this version does not know.
    pub unknown: u64,
    /// Items left alone because they already existed.
    pub existing: u64,
    /// Items not restored: their data is missing or damaged in the backup,
    /// or the target refused them. The rest is restored all the same.
    pub failed: u64,
    /// The first of them: (path below the target, reason).
    pub failures: Vec<(String, String)>,
    /// Permissions, attributes and dates the target could not take.
    pub xattr_failures: u64,
    /// Items restored under another name because Windows cannot create
    /// theirs (FORMAT-v2-windows.md 5): (name in the backup, name used),
    /// both as paths below the target.
    pub renamed: Vec<(String, String)>,
    /// Symbolic links Windows refused to create (no Developer Mode):
    /// (path below the target, stored target).
    pub links_refused: Vec<(String, String)>,
    pub current: String,
}

/// How many failed items a report names.
const FAILURES_NAMED: usize = 100;

impl RestoreReport {
    /// Counts an item that could not be restored and goes on, unless what
    /// went wrong would stop every other item too.
    fn fail(&mut self, path: &str, error: Error) -> Result<()> {
        use std::io::ErrorKind::{QuotaExceeded, ReadOnlyFilesystem, StorageFull};
        match &error {
            Error::Authentication(_) | Error::Format(_) | Error::NotFound(_) | Error::MissingBlob(_) => {}
            Error::Io(e) if !matches!(e.kind(), StorageFull | QuotaExceeded | ReadOnlyFilesystem) => {}
            _ => return Err(error),
        }
        self.failed += 1;
        if self.failures.len() < FAILURES_NAMED {
            self.failures.push((path.to_owned(), error.to_string()));
        }
        Ok(())
    }
}

/// The longest name the usual file systems take: bytes on Linux, UTF-16
/// units on Windows.
const NAME_MAX: usize = 255;

fn length(name: &[u8]) -> usize {
    if cfg!(windows) { String::from_utf8_lossy(name).encode_utf16().count() } else { name.len() }
}

/// "notes (restored).txt", "notes (restored 2).txt": the suffix goes before
/// a file's extension so the copy still opens with the same app. Folders
/// and names without an extension (".bashrc") get it at the end. A name
/// that would grow too long loses the end of its stem.
pub(crate) fn keep_both_name(name: &[u8], n: u32, folder: bool) -> Vec<u8> {
    let suffix = if n == 1 { " (restored)".to_owned() } else { format!(" (restored {n})") };
    let dot = name.iter().rposition(|&b| b == b'.').filter(|&i| !folder && i > 0 && i + 1 < name.len());
    // An "extension" that fills the name is not one worth keeping whole.
    let (stem, extension) = name.split_at(dot.filter(|&i| name.len() - i < NAME_MAX / 2).unwrap_or(name.len()));
    let room = NAME_MAX - suffix.len() - length(extension);
    let mut keep = stem.len();
    // Never cut a UTF-8 character in two.
    while keep > 0 && (length(&stem[..keep]) > room || stem.get(keep).is_some_and(|b| b & 0xC0 == 0x80)) {
        keep -= 1;
    }
    [&stem[..keep], suffix.as_bytes(), extension].concat()
}

/// Finds an entry by its path of names below a tree.
pub fn find<D: Destination + 'static>(repo: &Repository<D>, tree: &str, path: &[&[u8]]) -> Result<Option<Entry>> {
    let Some((first, rest)) = path.split_first() else { return Ok(None) };
    let Some(entry) = repo.load_tree(tree)?.into_iter().find(|e| e.name == *first) else { return Ok(None) };
    match (&entry.kind, rest.is_empty()) {
        (_, true) => Ok(Some(entry)),
        (EntryKind::Dir { subtree, .. }, false) => find(repo, subtree, rest),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::keep_both_name;

    #[test]
    fn keep_both_keeps_the_extension() {
        assert_eq!(keep_both_name(b"notes.txt", 1, false), b"notes (restored).txt");
        assert_eq!(keep_both_name(b"notes.txt", 2, false), b"notes (restored 2).txt");
        assert_eq!(keep_both_name(b".bashrc", 1, false), b".bashrc (restored)");
        assert_eq!(keep_both_name(b"Makefile", 1, false), b"Makefile (restored)");
        assert_eq!(keep_both_name(b"odd.", 1, false), b"odd. (restored)");
        assert_eq!(keep_both_name(b"my.folder", 1, true), b"my.folder (restored)");
        // 255 bytes at most on Linux, 255 UTF-16 units on Windows.
        let (had, kept) = if cfg!(windows) { (250, 240) } else { (125, 120) };
        let long = keep_both_name(format!("{}.txt", "é".repeat(had)).as_bytes(), 1, false);
        assert_eq!(String::from_utf8(long).unwrap(), format!("{} (restored).txt", "é".repeat(kept)));
        assert_eq!(keep_both_name(&[b'n'; 255], 12, true).len(), 255);
    }
}
