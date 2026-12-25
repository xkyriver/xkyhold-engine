//! Restore (FORMAT.md 10.2, FORMAT-v2.md section 6).
//!
//! Everything is created relative to an open folder, refusing to follow
//! symbolic links, so a restore never writes outside its target folder.
//! Files are written under a temporary name and renamed into place when
//! complete; metadata is applied last, folders after their contents.
//! The owner is never changed, setuid and setgid are never restored, and a
//! group is applied only when the restoring user belongs to it.

use std::collections::HashSet;
use std::ffi::CString;
use std::io::Write;
use std::os::fd::{AsFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

use rustix::fs::{
    AtFlags, FileType, Gid, Mode, OFlags, Timespec, Timestamps, XattrFlags, chownat, fchmod, fsetxattr, futimens,
    mkdirat, openat, renameat, statat, symlinkat, unlinkat, utimensat,
};

use super::{Conflict, RestoreOptions, RestoreReport, keep_both_name};
use crate::bytes::from_base64;
use crate::crypto::random_id;
use crate::destination::Destination;
use crate::pack::BlobType;
use crate::repo::Repository;
use crate::tree::{Entry, EntryKind, Meta, valid_name};
use crate::{Error, Result};

fn cname(name: &[u8]) -> CString {
    CString::new(name).expect("validated names have no NUL")
}

fn errno(e: rustix::io::Errno) -> Error {
    Error::Io(e.into())
}

fn timestamps(meta: &Meta) -> Option<Timestamps> {
    let ns = meta.time_ns()?;
    let ts = Timespec {
        tv_sec: i64::try_from(ns.div_euclid(1_000_000_000)).ok()?,
        tv_nsec: ns.rem_euclid(1_000_000_000) as _,
    };
    Some(Timestamps { last_access: ts, last_modification: ts })
}

/// How many files of one folder are restored at the same time.
const FILE_THREADS: usize = 6;
/// How many chunks of one file are fetched at the same time.
const CHUNK_WINDOW: usize = 4;

/// Applies group, extended attributes, permissions and times. Returns how
/// many attributes and permissions the target refused: some disks (exFAT)
/// have none.
fn apply_meta(fd: &OwnedFd, meta: &Meta, default_mode: u32, groups: &[u32]) -> Result<u64> {
    if let Some(gid) = group_to_apply(meta, groups) {
        // Owner stays; only the group changes.
        let _ = rustix::fs::fchown(fd, None, Some(Gid::from_raw(gid)));
    }
    let mut failures = 0;
    // Before the permissions: a read-only item takes no attributes.
    for attr in meta.xattrs.iter().flatten() {
        let ok = from_base64(&attr.value)
            .ok()
            .is_some_and(|value| fsetxattr(fd, attr.name.as_str(), &value, XattrFlags::empty()).is_ok());
        if !ok {
            failures += 1;
        }
    }
    let mode = meta.mode.unwrap_or(default_mode) & 0o1777;
    if fchmod(fd, Mode::from_raw_mode(mode)).is_err() {
        failures += 1;
    }
    if let Some(times) = timestamps(meta) {
        futimens(fd, &times).map_err(errno)?;
    }
    Ok(failures)
}

/// Writes one file under a temporary name, applies its metadata and
/// renames it into place. Returns the extended attributes refused.
#[allow(clippy::too_many_arguments)]
fn write_file<D: Destination + 'static>(
    repo: &Repository<D>,
    dir: &OwnedFd,
    name: &[u8],
    entry: &Entry,
    content: &[String],
    groups: &[u32],
    cancelled: &dyn Fn() -> Result<()>,
    sent: &dyn Fn(u64),
) -> Result<u64> {
    let temp = format!(".xkyhold-{}.tmp", random_id()).into_bytes();
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = openat(dir, cname(&temp).as_c_str(), flags, Mode::from_raw_mode(0o600)).map_err(errno)?;
    let written = (|| {
        let mut file = std::fs::File::from(fd.try_clone()?);
        // A few chunks are fetched at once, then written in order.
        for window in content.chunks(CHUNK_WINDOW) {
            cancelled()?;
            let chunks: Vec<Result<Vec<u8>>> = std::thread::scope(|scope| {
                let jobs: Vec<_> =
                    window.iter().map(|id| scope.spawn(move || repo.load_blob(BlobType::Data, id))).collect();
                jobs.into_iter().map(|j| j.join().unwrap_or(Err(Error::Bug("download thread failed")))).collect()
            });
            for chunk in chunks {
                let chunk = chunk?;
                file.write_all(&chunk)?;
                sent(chunk.len() as u64);
            }
        }
        let failures = apply_meta(&fd, &entry.meta, 0o644, groups)?;
        renameat(dir, cname(&temp).as_c_str(), dir, cname(name).as_c_str()).map_err(errno)?;
        Ok(failures)
    })();
    if written.is_err() {
        let _ = unlinkat(dir, cname(&temp).as_c_str(), AtFlags::empty());
    }
    written
}

/// The groups the restoring user belongs to.
fn my_groups() -> Vec<u32> {
    let mut groups: Vec<u32> = rustix::process::getgroups().unwrap_or_default().iter().map(|g| g.as_raw()).collect();
    groups.push(rustix::process::getegid().as_raw());
    groups
}

/// The group to apply, if any: names win over numbers when the name exists
/// here, and only groups the restoring user belongs to are applied.
fn group_to_apply(meta: &Meta, mine: &[u32]) -> Option<u32> {
    let by_name = meta.group.as_deref().and_then(uzers::get_group_by_name).map(|g| g.gid());
    let gid = by_name.or(meta.gid)?;
    mine.contains(&gid).then_some(gid)
}

struct Restorer<'r, 'o, D: Destination + 'static> {
    repo: &'r Repository<D>,
    options: &'o RestoreOptions<'o>,
    report: RestoreReport,
    on_progress: &'o mut dyn FnMut(&RestoreReport),
    groups: Vec<u32>,
}

impl<D: Destination + 'static> Restorer<'_, '_, D> {
    fn check_cancel(&self) -> Result<()> {
        match self.options.cancel {
            Some(flag) if flag.load(Ordering::Relaxed) => Err(Error::Aborted),
            _ => Ok(()),
        }
    }

    /// Decides the name to create. `None`: leave the existing item alone.
    /// `taken` holds the names this folder's items have in the backup and
    /// the new ones given so far: no two items may end up under one name.
    fn place(
        &mut self,
        dir: &OwnedFd,
        name: &[u8],
        want_dir: bool,
        taken: &mut HashSet<Vec<u8>>,
    ) -> Result<Option<(Vec<u8>, bool)>> {
        let existing = match statat(dir, cname(name).as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => FileType::from_raw_mode(st.st_mode),
            Err(rustix::io::Errno::NOENT) => return Ok(Some((name.to_vec(), false))),
            Err(e) => return Err(errno(e)),
        };
        // Folders merge: their contents are checked one by one.
        if want_dir && existing == FileType::Directory {
            return Ok(Some((name.to_vec(), true)));
        }
        match self.options.conflict {
            Conflict::Skip => {
                self.report.existing += 1;
                Ok(None)
            }
            Conflict::Replace if existing == FileType::Directory => {
                // Never remove a whole folder to put a file in its place.
                self.report.existing += 1;
                Ok(None)
            }
            Conflict::Replace => Ok(Some((name.to_vec(), false))),
            Conflict::KeepBoth => {
                for n in 1.. {
                    let candidate = keep_both_name(name, n, want_dir);
                    if taken.contains(&candidate) {
                        continue;
                    }
                    match statat(dir, cname(&candidate).as_c_str(), AtFlags::SYMLINK_NOFOLLOW) {
                        Err(rustix::io::Errno::NOENT) => {
                            taken.insert(candidate.clone());
                            return Ok(Some((candidate, false)));
                        }
                        Err(e) => return Err(errno(e)),
                        Ok(_) => {}
                    }
                }
                unreachable!()
            }
        }
    }

    fn apply_meta(&mut self, fd: &OwnedFd, meta: &Meta, default_mode: u32) -> Result<()> {
        self.report.xattr_failures += apply_meta(fd, meta, default_mode, &self.groups)?;
        Ok(())
    }

    /// Restores the files of one folder, several at a time. Names are
    /// decided first, in order, so "keep both" never picks one name twice.
    fn restore_files(
        &mut self,
        dir: &OwnedFd,
        files: &[(&Entry, &[String], String)],
        taken: &mut HashSet<Vec<u8>>,
    ) -> Result<()> {
        let mut jobs = Vec::new();
        for (entry, content, path) in files {
            match self.place(dir, &entry.name, false, taken) {
                Ok(Some((name, _))) => jobs.push((name, *entry, *content, path.as_str())),
                Ok(None) => {}
                Err(err) => self.report.fail(path, err)?,
            }
        }
        enum Event {
            Bytes(u64),
            Done(String, Result<u64>),
        }
        let (repo, groups, user_cancel) = (self.repo, self.groups.clone(), self.options.cancel);
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let (tx, rx) = mpsc::channel::<Event>();
        let mut failure: Option<Error> = None;
        std::thread::scope(|scope| {
            for _ in 0..FILE_THREADS.min(jobs.len()) {
                let (tx, jobs, next, stop, groups) = (tx.clone(), &jobs, &next, &stop, &groups);
                scope.spawn(move || {
                    loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        if i >= jobs.len() || stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let (name, entry, content, path) = &jobs[i];
                        let cancelled = || {
                            if stop.load(Ordering::SeqCst) || user_cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                                Err(Error::Aborted)
                            } else {
                                Ok(())
                            }
                        };
                        let result = write_file(repo, dir, name, entry, content, groups, &cancelled, &|n| {
                            let _ = tx.send(Event::Bytes(n));
                        });
                        let _ = tx.send(Event::Done((*path).to_owned(), result));
                    }
                });
            }
            drop(tx);
            for event in rx {
                match event {
                    Event::Bytes(n) => self.report.bytes += n,
                    Event::Done(path, Ok(xattr_failures)) => {
                        self.report.files += 1;
                        self.report.xattr_failures += xattr_failures;
                        self.report.current = path;
                    }
                    Event::Done(path, Err(err)) => {
                        if let Err(err) = self.report.fail(&path, err) {
                            stop.store(true, Ordering::SeqCst);
                            if failure.is_none() || matches!(failure, Some(Error::Aborted)) {
                                failure = Some(err);
                            }
                        }
                    }
                }
                (self.on_progress)(&self.report);
            }
        });
        match failure {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    fn restore_symlink(
        &mut self,
        dir: &OwnedFd,
        entry: &Entry,
        target: &[u8],
        taken: &mut HashSet<Vec<u8>>,
    ) -> Result<()> {
        let Some((name, _)) = self.place(dir, &entry.name, false, taken)? else { return Ok(()) };
        let temp = format!(".xkyhold-{}.tmp", random_id()).into_bytes();
        symlinkat(cname(target).as_c_str(), dir, cname(&temp).as_c_str()).map_err(errno)?;
        let done = (|| {
            if let Some(gid) = group_to_apply(&entry.meta, &self.groups) {
                let _ =
                    chownat(dir, cname(&temp).as_c_str(), None, Some(Gid::from_raw(gid)), AtFlags::SYMLINK_NOFOLLOW);
            }
            if let Some(times) = timestamps(&entry.meta) {
                utimensat(dir, cname(&temp).as_c_str(), &times, AtFlags::SYMLINK_NOFOLLOW).map_err(errno)?;
            }
            renameat(dir, cname(&temp).as_c_str(), dir, cname(&name).as_c_str()).map_err(errno)
        })();
        if done.is_err() {
            let _ = unlinkat(dir, cname(&temp).as_c_str(), AtFlags::empty());
        }
        done?;
        self.report.symlinks += 1;
        Ok(())
    }

    fn restore_dir(
        &mut self,
        dir: &OwnedFd,
        entry: &Entry,
        subtree: &str,
        path: &str,
        taken: &mut HashSet<Vec<u8>>,
    ) -> Result<()> {
        // First, so a folder that cannot be read removes nothing.
        let children = self.repo.load_tree(subtree)?;
        let Some((name, exists)) = self.place(dir, &entry.name, true, taken)? else { return Ok(()) };
        if !exists {
            if self.options.conflict == Conflict::Replace && name == entry.name {
                // A file or link is in the way: Replace removes it.
                let _ = unlinkat(dir, cname(&name).as_c_str(), AtFlags::empty());
            }
            mkdirat(dir, cname(&name).as_c_str(), Mode::from_raw_mode(0o700)).map_err(errno)?;
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = openat(dir, cname(&name).as_c_str(), flags, Mode::empty()).map_err(errno)?;
        self.restore_entries(&fd, &children, path)?;
        // Last, so writing the contents does not change the folder's time.
        if !exists {
            self.apply_meta(&fd, &entry.meta, 0o755)?;
        }
        self.report.folders += 1;
        Ok(())
    }

    fn restore_entries(&mut self, dir: &OwnedFd, entries: &[Entry], path: &str) -> Result<()> {
        let child = |entry: &Entry| format!("{path}{}{}", if path.is_empty() { "" } else { "/" }, entry.display_name());
        let files: Vec<(&Entry, &[String], String)> = entries
            .iter()
            .filter(|e| valid_name(&e.name))
            .filter_map(|e| match &e.kind {
                EntryKind::File { content, .. } => Some((e, content.as_slice(), child(e))),
                _ => None,
            })
            .collect();
        let mut taken = entries.iter().map(|e| e.name.clone()).collect();
        self.restore_files(dir, &files, &mut taken)?;
        for entry in entries {
            self.check_cancel()?;
            if !valid_name(&entry.name) {
                self.report.bad_names += 1;
                continue;
            }
            let child = child(entry);
            let restored = match &entry.kind {
                EntryKind::File { .. } => Ok(()),
                EntryKind::Dir { subtree, mount } => {
                    if *mount {
                        self.report.mounts += 1;
                    }
                    self.restore_dir(dir, entry, subtree, &child, &mut taken)
                }
                EntryKind::Symlink { target, .. } => self.restore_symlink(dir, entry, target, &mut taken),
                EntryKind::Unknown(_) => {
                    self.report.unknown += 1;
                    Ok(())
                }
            };
            if let Err(err) = restored {
                self.report.fail(&child, err)?;
            }
            if !matches!(entry.kind, EntryKind::File { .. }) {
                (self.on_progress)(&self.report);
            }
        }
        Ok(())
    }
}

/// Restores `entries` (a folder's listing, or part of it) into `target`,
/// which must be an existing folder.
pub fn restore<D: Destination + 'static>(
    repo: &Repository<D>,
    entries: &[Entry],
    target: &Path,
    options: &RestoreOptions<'_>,
    on_progress: &mut dyn FnMut(&RestoreReport),
) -> Result<RestoreReport> {
    if rustix::process::geteuid().is_root() {
        return Err(Error::Root);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let dir = openat(rustix::fs::CWD, target, flags, Mode::empty()).map_err(errno)?;
    let mut restorer = Restorer { repo, options, report: RestoreReport::default(), on_progress, groups: my_groups() };
    restorer.restore_entries(&dir, entries, "")?;
    let _ = rustix::fs::fsync(dir.as_fd());
    Ok(restorer.report)
}
