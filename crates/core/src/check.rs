//! Check (FORMAT.md 10.5).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;

use crate::bytes::sha256_hex;
use crate::destination::{Destination, Dir};
use crate::pack::BlobType;
use crate::prune::reachable;
use crate::repo::Repository;
use crate::{Error, Result};

/// How many blobs a full check downloads at the same time.
const CHECK_THREADS: usize = 6;

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CheckReport {
    pub packs: usize,
    /// Packs named in the index that are not in the destination.
    pub missing_packs: Vec<String>,
    /// Packs whose content does not match their name.
    pub damaged_packs: Vec<String>,
    /// Index files and snapshots that cannot be read.
    pub damaged_index: Vec<String>,
    pub damaged_snapshots: Vec<String>,
    /// Blobs a snapshot needs that the index does not know.
    pub missing_blobs: usize,
    /// Blobs that failed to decrypt or verify (full check only).
    pub damaged_blobs: usize,
    pub blobs_checked: usize,
}

impl CheckReport {
    pub fn ok(&self) -> bool {
        self.missing_packs.is_empty()
            && self.damaged_packs.is_empty()
            && self.damaged_index.is_empty()
            && self.damaged_snapshots.is_empty()
            && self.missing_blobs == 0
            && self.damaged_blobs == 0
    }
}

/// Makes the next backup upload again what a check found missing or damaged
/// (FORMAT.md 10.5). Without this, the index still names the lost data, and
/// a new backup would count it as stored. A damaged index file is rebuilt
/// from the packs, and a snapshot that cannot be read goes to the trash.
/// Returns how many things were put right. The caller holds the exclusive
/// lock.
///
/// Nothing is dropped on the word of one listing: the packs are listed
/// again, a missing one is asked for by name, and a damaged one is
/// downloaded and hashed. What is still good in a damaged one is kept.
pub fn repair<D: Destination + 'static>(repo: &mut Repository<D>, report: &CheckReport) -> Result<usize> {
    // Everything is missing from a disk that is not there.
    repo.confirm()?;
    let mut done = 0;
    // Something is not in the index, and there are packs it does not mention:
    // an index file was lost whole.
    let known: HashSet<String> = repo.packs().into_keys().collect();
    let lost_index =
        report.missing_blobs > 0 && repo.dest.list(Dir::Packs, true)?.iter().any(|p| !known.contains(&p.name));
    if !repo.damaged_index().is_empty() || lost_index {
        done += repo.damaged_index().len().max(1);
        repo.rebuild_index()?;
    }
    for id in &report.damaged_snapshots {
        if matches!(repo.load_snapshot(id), Err(Error::Authentication(_))) {
            repo.trash_snapshot(id)?;
            done += 1;
        }
    }
    let mut lost = HashSet::new();
    let mut damaged = Vec::new();
    // Drive answers by name from its last listing: look again.
    repo.dest.list(Dir::Packs, true)?;
    for name in &report.missing_packs {
        match repo.dest.get(Dir::Packs, name, Some((0, 1))) {
            Err(Error::NotFound(_)) => {
                lost.insert(name.clone());
            }
            Ok(_) => {}
            Err(e) => return Err(e),
        }
    }
    for name in &report.damaged_packs {
        match repo.dest.get(Dir::Packs, name, None) {
            Ok(data) if sha256_hex(&data) == *name => {}
            Ok(_) => {
                lost.insert(name.clone());
                damaged.push(name);
            }
            Err(Error::NotFound(_)) => {
                lost.insert(name.clone());
            }
            Err(e) => return Err(e),
        }
    }
    if lost.is_empty() {
        return Ok(done);
    }
    if let Err(e) = rescue(repo, &damaged) {
        repo.abandon();
        return Err(e);
    }
    repo.drop_packs(&lost);
    repo.load_index_without(&lost)?;
    repo.consolidate_index()?;
    for name in damaged {
        repo.dest.trash(Dir::Packs, name)?;
    }
    Ok(done + lost.len())
}

/// Writes what can still be read of damaged packs into new ones: older
/// backups may need it, and the computer may no longer have it.
fn rescue<D: Destination + 'static>(repo: &mut Repository<D>, damaged: &[&String]) -> Result<()> {
    let packs = repo.packs();
    for blob in damaged.iter().filter_map(|name| packs.get(*name)).flatten() {
        match repo.load_blob(blob.kind, &blob.id) {
            Ok(data) => repo.rewrite_blob(blob.kind, &blob.id, &data)?,
            Err(Error::Authentication(_) | Error::Format(_) | Error::MissingBlob(_)) => {}
            Err(e) => return Err(e),
        }
    }
    repo.flush()
}

/// Quick check: every pack named in the index exists, and its checksum
/// (from the destination, or computed when it has none and `full` is set)
/// matches its name, and it is not cut short; every blob a snapshot needs is in the index. With
/// `full`, every needed blob is also downloaded and verified.
pub fn check<D: Destination + 'static>(
    repo: &Repository<D>,
    full: bool,
    cancel: Option<&AtomicBool>,
    on_progress: &mut dyn FnMut(usize),
) -> Result<CheckReport> {
    repo.confirm()?;
    let mut report = CheckReport::default();
    let stored: HashMap<String, (u64, Option<String>)> =
        repo.dest.list(Dir::Packs, true)?.into_iter().map(|o| (o.name, (o.size, o.sha256))).collect();
    let packs = repo.packs();
    report.packs = packs.len();
    for (name, blobs) in &packs {
        // Cut short, as a disk unplugged too soon leaves files: seen without
        // reading anything, also where the destination has no checksums.
        let end = blobs.iter().map(|b| b.offset + b.length).max().unwrap_or(0);
        match stored.get(name) {
            None => report.missing_packs.push(name.clone()),
            Some((size, _)) if *size <= end => report.damaged_packs.push(name.clone()),
            Some((_, Some(sum))) if sum != name => report.damaged_packs.push(name.clone()),
            Some((_, None)) if full => {
                if sha256_hex(&repo.dest.get(Dir::Packs, name, None)?) != *name {
                    report.damaged_packs.push(name.clone());
                }
            }
            Some(_) => {}
        }
    }
    let (snapshots, damaged) = repo.read_snapshots()?;
    report.damaged_snapshots = damaged;
    report.damaged_index = repo.damaged_index().iter().cloned().collect();
    report.damaged_index.sort();
    let live = match reachable(repo, &snapshots) {
        Ok(live) => live,
        Err(Error::MissingBlob(_) | Error::Authentication(_)) => {
            report.missing_blobs += 1;
            // Say which pack it is, so that it can be repaired. The packs
            // with folder lists are few and small.
            for (name, blobs) in &packs {
                if blobs.iter().any(|b| b.kind == BlobType::Tree)
                    && !report.missing_packs.contains(name)
                    && !report.damaged_packs.contains(name)
                    && sha256_hex(&repo.dest.get(Dir::Packs, name, None)?) != *name
                {
                    report.damaged_packs.push(name.clone());
                }
            }
            report.missing_packs.sort();
            report.damaged_packs.sort();
            return Ok(report);
        }
        Err(e) => return Err(e),
    };
    let ids: Vec<&String> = live.iter().collect();
    let mut located = Vec::new();
    for id in ids {
        match repo.locate(id) {
            Some((_, entry)) => located.push((id.as_str(), entry.kind)),
            None => report.missing_blobs += 1,
        }
    }
    if !full {
        report.blobs_checked = located.len();
        on_progress(report.blobs_checked);
    } else {
        // Download and verify several blobs at a time.
        let next = AtomicUsize::new(0);
        let (tx, rx) = mpsc::channel::<Result<()>>();
        let mut fatal = None;
        std::thread::scope(|scope| {
            for _ in 0..CHECK_THREADS {
                let (tx, next, located) = (tx.clone(), &next, &located);
                scope.spawn(move || {
                    loop {
                        let i = next.fetch_add(1, Ordering::SeqCst);
                        let Some((id, kind)) = located.get(i) else { break };
                        if tx.send(repo.load_blob(*kind, id).map(|_| ())).is_err() {
                            break;
                        }
                    }
                });
            }
            drop(tx);
            for outcome in rx {
                match outcome {
                    Ok(()) => {}
                    Err(Error::MissingBlob(_)) => report.missing_blobs += 1,
                    Err(Error::Authentication(_) | Error::Format(_)) => report.damaged_blobs += 1,
                    Err(e) => {
                        // Stop the others: the network or the destination failed.
                        next.store(usize::MAX / 2, Ordering::SeqCst);
                        fatal.get_or_insert(e);
                    }
                }
                report.blobs_checked += 1;
                on_progress(report.blobs_checked);
                if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                    next.store(usize::MAX / 2, Ordering::SeqCst);
                    fatal.get_or_insert(Error::Aborted);
                }
            }
        });
        if let Some(e) = fatal {
            return Err(e);
        }
    }
    report.missing_packs.sort();
    report.damaged_packs.sort();
    Ok(report)
}
