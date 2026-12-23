//! Data lost at the destination comes back with the next backup.
#![cfg(unix)]

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use xkyhold_core::backup::{BackupOptions, backup};
use xkyhold_core::check::{CheckReport, check, repair};
use xkyhold_core::crypto::{Argon2Params, Credential};
use xkyhold_core::destination::{Destination, Dir, MemoryDestination};
use xkyhold_core::repo::{Options, Repository};
use xkyhold_core::restore::{RestoreOptions, restore};

const FAST: Argon2Params = Argon2Params { memory_kib: 1024, iterations: 1, parallelism: 1 };
type Repo = Repository<Arc<MemoryDestination>>;

fn open(dest: &Arc<MemoryDestination>) -> Repo {
    Repository::open(dest.clone(), &Credential::Password("pw".to_owned().into()), Options::default()).unwrap()
}

fn save(repo: &mut Repo, home: &Path, day: u32) {
    let parent = repo.list_snapshots().unwrap().pop();
    let mut o = BackupOptions::new("pc".into(), format!("2026-01-{day:02}T00:00:00.000Z"));
    o.mount_points = Some(HashSet::new());
    o.parent = parent.as_ref();
    backup(repo, home, o, &mut |_| {}).unwrap();
}

fn quick(dest: &Arc<MemoryDestination>) -> CheckReport {
    check(&open(dest), false, None, &mut |_| {}).unwrap()
}

/// A repository with two backups of one home folder.
fn two_backups(home: &Path) -> Arc<MemoryDestination> {
    std::fs::create_dir(home.join("d")).unwrap();
    std::fs::write(home.join("d/f"), vec![7u8; 5000]).unwrap();
    let dest = Arc::new(MemoryDestination::default());
    let (mut repo, _) = Repository::create(dest.clone(), "pw", FAST, "t".into(), Options::default()).unwrap();
    save(&mut repo, home, 1);
    std::fs::write(home.join("g"), b"later").unwrap();
    save(&mut repo, home, 2);
    dest
}

#[test]
fn lost_packs_are_uploaded_again() {
    let home = tempfile::tempdir().unwrap();
    let dest = two_backups(home.path());
    for pack in dest.list(Dir::Packs, true).unwrap() {
        dest.trash(Dir::Packs, &pack.name).unwrap();
    }
    let report = quick(&dest);
    assert!(!report.ok());

    // A backup alone does not bring them back: the index still names them.
    save(&mut open(&dest), home.path(), 3);
    assert!(!quick(&dest).ok());

    let mut repo = open(&dest);
    let report = check(&repo, false, None, &mut |_| {}).unwrap();
    assert_eq!(repair(&mut repo, &report).unwrap(), report.missing_packs.len());
    save(&mut repo, home.path(), 4);
    drop(repo);

    // Everything is there again and restores, from a new session.
    let repo = open(&dest);
    let snap = repo.list_snapshots().unwrap().pop().unwrap();
    let out = tempfile::tempdir().unwrap();
    let entries = repo.load_tree(&snap.roots[0].tree).unwrap();
    restore(&repo, &entries, out.path(), &RestoreOptions::default(), &mut |_| {}).unwrap();
    assert_eq!(std::fs::read(out.path().join("d/f")).unwrap(), vec![7u8; 5000]);
    assert!(quick(&dest).missing_packs.is_empty());
}

#[test]
fn a_listing_is_not_proof() {
    let home = tempfile::tempdir().unwrap();
    let dest = two_backups(home.path());
    let packs: Vec<String> = dest.list(Dir::Packs, true).unwrap().into_iter().map(|p| p.name).collect();
    // A report that says everything is lost, while it is all there.
    let wrong = CheckReport { missing_packs: packs.clone(), damaged_packs: packs, ..CheckReport::default() };
    let mut repo = open(&dest);
    assert_eq!(repair(&mut repo, &wrong).unwrap(), 0);
    assert!(quick(&dest).ok());
}
