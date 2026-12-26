//! The list of backups shown to a person comes from the local cache; what
//! protects data still reads the destination.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use xkyhold_core::Result;
use xkyhold_core::backup::{BackupOptions, backup};
use xkyhold_core::crypto::{Argon2Params, Credential};
use xkyhold_core::destination::{Destination, Dir, MemoryDestination, StoredObject};
use xkyhold_core::repo::{Options, Repository};

const FAST: Argon2Params = Argon2Params { memory_kib: 1024, iterations: 1, parallelism: 1 };

/// Counts how many snapshots are read from the destination.
#[derive(Default)]
struct Counting {
    inner: MemoryDestination,
    read: AtomicUsize,
}

impl Destination for Counting {
    fn put(&self, dir: Dir, name: &str, data: &[u8]) -> Result<()> {
        self.inner.put(dir, name, data)
    }
    fn get(&self, dir: Dir, name: &str, range: Option<(u64, u64)>) -> Result<Vec<u8>> {
        if dir == Dir::Snapshots {
            self.read.fetch_add(1, Ordering::Relaxed);
        }
        self.inner.get(dir, name, range)
    }
    fn list(&self, dir: Dir, fresh: bool) -> Result<Vec<StoredObject>> {
        self.inner.list(dir, fresh)
    }
    fn trash(&self, dir: Dir, name: &str) -> Result<()> {
        self.inner.trash(dir, name)
    }
}

fn save(repo: &mut Repository<Arc<Counting>>, home: &Path, time: &str) {
    let mut o = BackupOptions::new("pc".into(), time.into());
    o.mount_points = Some(HashSet::new());
    std::fs::write(home.join("when"), time).unwrap();
    backup(repo, home, o, &mut |_| {}).unwrap();
}

#[test]
fn the_list_is_read_once_and_stays_true() {
    let (home, cache) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let options = || Options { cache: Some(cache.path().to_path_buf()), ..Options::default() };
    let dest = Arc::new(Counting::default());
    let mut repo = Repository::create(dest.clone(), "pw", FAST, "t".into(), options()).unwrap().0;
    for day in 10..22 {
        save(&mut repo, home.path(), &format!("2026-12-{day}T10:00:00.000Z"));
    }
    let reads = || dest.read.swap(0, Ordering::Relaxed);
    reads();

    let first = repo.known_snapshots().unwrap();
    assert_eq!((first.len(), reads()), (12, 12));
    assert!(first.is_sorted_by(|a, b| a.time < b.time));
    // Read before, also by another session: nothing to download.
    let again = Repository::open(dest.clone(), &Credential::Password("pw".to_owned().into()), options()).unwrap();
    let ids = |l: &[xkyhold_core::snapshot::Snapshot]| l.iter().map(|s| s.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&again.known_snapshots().unwrap()), ids(&first));
    assert_eq!(reads(), 0);

    assert_eq!(again.known_snapshot(&first[3].id).unwrap().time, first[3].time);
    assert_eq!(reads(), 0);

    // One removed goes from the list, and from the cache.
    repo.trash_snapshot(&first[0].id).unwrap();
    assert_eq!(repo.known_snapshots().unwrap().len(), 11);
    let dir = cache.path().join(&repo.config.repo_id).join("snapshots");
    assert!(!dir.join(&first[0].id).exists());

    // A cached file that is not what it says is read again.
    std::fs::copy(dir.join(&first[1].id), dir.join(&first[2].id)).unwrap();
    reads();
    assert_eq!(repo.known_snapshots().unwrap()[1].time, first[2].time);
    assert_eq!(reads(), 1);

    // The full list always asks the destination.
    assert_eq!(repo.list_snapshots().unwrap().len(), 11);
    assert_eq!(reads(), 11);
}
