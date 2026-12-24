//! What went missing between two backups of the same folder.
//!
//! A folder deleted by mistake (or by malware) empties the next backup too,
//! and retention later drops the ones that still had it. The app compares
//! each backup with the previous one and says so while the files can still
//! be restored. Unchanged folders share the same tree, so only what changed
//! is read.

use std::collections::{HashMap, HashSet};

use crate::Result;
use crate::destination::Destination;
use crate::repo::Repository;
use crate::snapshot::{Root, Snapshot};
use crate::tree::{Entry, EntryKind};

/// Fewer files than this is everyday work.
const WORTH_SAYING: i64 = 100;
/// The names an overall drop goes down to: `.config/app/Cache`.
const DEPTH: usize = 3;
/// How many places are named.
const PLACES: usize = 5;

/// A folder with fewer files than in the previous backup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loss {
    /// Relative to the home folder; empty for the home folder itself.
    pub path: String,
    pub files: u64,
}

struct Counter<'r, D: Destination + 'static> {
    repo: &'r Repository<D>,
    files: HashMap<String, i64>,
}

fn subtree(entry: &Entry) -> Option<&str> {
    match &entry.kind {
        EntryKind::Dir { subtree, .. } => Some(subtree),
        _ => None,
    }
}

impl<D: Destination + 'static> Counter<'_, D> {
    fn count(&mut self, tree: &str) -> Result<i64> {
        if let Some(n) = self.files.get(tree) {
            return Ok(*n);
        }
        let mut n = 0;
        for entry in self.repo.load_tree(tree)? {
            n += match &entry.kind {
                EntryKind::File { .. } => 1,
                EntryKind::Dir { subtree, .. } => self.count(subtree)?,
                _ => 0,
            };
        }
        self.files.insert(tree.to_owned(), n);
        Ok(n)
    }

    /// Files in `old` minus files in `new`, reading only what differs.
    fn net(&mut self, old: Option<&str>, new: Option<&str>) -> Result<i64> {
        let (old, new) = match (old, new) {
            (Some(a), Some(b)) if a == b => return Ok(0),
            (Some(a), Some(b)) => (self.repo.load_tree(a)?, self.repo.load_tree(b)?),
            (Some(a), None) => return self.count(a),
            (None, Some(b)) => return Ok(-self.count(b)?),
            (None, None) => return Ok(0),
        };
        let is_file = |e: &&Entry| matches!(e.kind, EntryKind::File { .. });
        let mut n = old.iter().filter(is_file).count() as i64 - new.iter().filter(is_file).count() as i64;
        for (_, a, b) in pairs(&old, &new) {
            n += self.net(a, b)?;
        }
        Ok(n)
    }

    /// The deepest folders (down to [`DEPTH`] names) that lost files.
    fn places(&mut self, old: &str, new: &str, path: &str, depth: usize, out: &mut Vec<Loss>) -> Result<()> {
        // Files kept right in this folder, unless they only moved further in.
        let gone = self.net(Some(old), Some(new))?;
        let (old, new) = (self.repo.load_tree(old)?, self.repo.load_tree(new)?);
        let is_file = |e: &&Entry| matches!(e.kind, EntryKind::File { .. });
        let loose = old.iter().filter(is_file).count() as i64 - new.iter().filter(is_file).count() as i64;
        if loose.min(gone) > 0 {
            out.push(Loss { path: path.to_owned(), files: loose.min(gone) as u64 });
        }
        for (name, a, b) in pairs(&old, &new) {
            let path = if path.is_empty() { name } else { format!("{path}/{name}") };
            match (a, b) {
                (Some(a), Some(b)) if a == b => {}
                (Some(a), Some(b)) if depth + 1 < DEPTH => self.places(a, b, &path, depth + 1, out)?,
                (Some(a), b) => {
                    let lost = self.net(Some(a), b)?;
                    if lost > 0 {
                        out.push(Loss { path, files: lost as u64 });
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// The folders of two listings, matched by name.
fn pairs<'a>(old: &'a [Entry], new: &'a [Entry]) -> Vec<(String, Option<&'a str>, Option<&'a str>)> {
    let by_name: HashMap<&[u8], &str> = new.iter().filter_map(|e| Some((&e.name[..], subtree(e)?))).collect();
    let known: HashSet<&[u8]> = old.iter().filter(|e| subtree(e).is_some()).map(|e| &e.name[..]).collect();
    let was = old.iter().filter_map(|e| Some((e.display_name(), Some(subtree(e)?), by_name.get(&e.name[..]).copied())));
    let is_new = new.iter().filter(|e| !known.contains(&e.name[..]));
    was.chain(is_new.filter_map(|e| Some((e.display_name(), None, Some(subtree(e)?))))).collect()
}

/// Same folder, same rules, same choice: otherwise fewer files is what the
/// person asked for.
fn comparable(a: &Root, b: &Root) -> bool {
    a.source == b.source && a.left_out == b.left_out && a.chosen == b.chosen
}

/// Folders that lost files between two backups in a way worth telling the
/// person about; empty when all looks normal. Either
/// - a folder of theirs, right inside the home folder and not hidden, lost
///   half its files or more; or
/// - the whole backup lost 30 % of its files or more.
///
/// Losses under [`WORTH_SAYING`] files are never mentioned.
pub fn losses<D: Destination + 'static>(repo: &Repository<D>, old: &Snapshot, new: &Snapshot) -> Result<Vec<Loss>> {
    let (Some(a), Some(b)) = (old.roots.first(), new.roots.first()) else { return Ok(Vec::new()) };
    if a.tree == b.tree || !comparable(a, b) {
        return Ok(Vec::new());
    }
    let mut counter = Counter { repo, files: HashMap::new() };
    let mut found = Vec::new();
    let (was, now) = (old.stats.files as i64, new.stats.files as i64);
    if was - now >= WORTH_SAYING && now * 10 <= was * 7 {
        counter.places(&a.tree, &b.tree, "", 0, &mut found)?;
    } else {
        let (old, new) = (repo.load_tree(&a.tree)?, repo.load_tree(&b.tree)?);
        for (name, a, b) in pairs(&old, &new).into_iter().filter(|(name, ..)| !name.starts_with('.')) {
            let lost = counter.net(a, b)?;
            if lost >= WORTH_SAYING
                && let Some(a) = a
                && lost * 2 >= counter.count(a)?
            {
                found.push(Loss { path: name, files: lost as u64 });
            }
        }
    }
    found.sort_by(|a, b| b.files.cmp(&a.files).then_with(|| a.path.cmp(&b.path)));
    found.truncate(PLACES);
    Ok(found)
}
