//! Data lost at the destination comes back with the next backup.
#![cfg(unix)]

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use xkyhold_core::backup::{BackupOptions, backup};
use xkyhold_core::check::{CheckReport, check, repair};
use xkyhold_core::crypto::{Argon2Params, Credential};
use xkyhold_core::destination::{Destination, Dir, MemoryDestination};
use xkyhold_core::prune::prune;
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

/// Two computers can store the same data at the same time, each in a pack of
/// its own. Losing one of them must not make the other be forgotten.
#[test]
fn the_other_copy_of_lost_data_is_kept() {
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    for home in [&one, &two] {
        std::fs::write(home.path().join("same"), vec![7u8; 5000]).unwrap();
        std::fs::write(home.path().join("own"), home.path().to_string_lossy().as_bytes()).unwrap();
    }
    let dest = Arc::new(MemoryDestination::default());
    let (first, _) = Repository::create(dest.clone(), "pw", FAST, "t".into(), Options::default()).unwrap();
    // Both opened before either backed up, so both send the file.
    let mut sessions = [first, open(&dest)];
    for (repo, home) in sessions.iter_mut().zip([&one, &two]) {
        let mut o = BackupOptions::new("pc".into(), "2026-01-01T00:00:00.000Z".into());
        o.mount_points = Some(HashSet::new());
        backup(repo, home.path(), o, &mut |_| {}).unwrap();
    }
    let id = sessions[0].keys.blob_id(&[7u8; 5000]);
    let holders: Vec<String> = sessions.iter().map(|r| r.locate(&id).unwrap().0.to_owned()).collect();
    assert_ne!(holders[0], holders[1], "stored twice");
    drop(sessions);

    // Lose the one the index happens to point at.
    let mut repo = open(&dest);
    let used = repo.locate(&id).unwrap().0.to_owned();
    let other = holders.into_iter().find(|h| *h != used).unwrap();
    dest.trash(Dir::Packs, &used).unwrap();
    let report = check(&repo, false, None, &mut |_| {}).unwrap();
    assert_eq!(repair(&mut repo, &report).unwrap(), 1);
    assert_eq!(repo.locate(&id).map(|(pack, _)| pack), Some(other.as_str()));
    assert_eq!(open(&dest).locate(&id).map(|(pack, _)| pack), Some(other.as_str()));
}

/// The bytes of one stored object, damaged in place.
fn damage(dest: &Arc<MemoryDestination>, dir: Dir, name: &str) {
    let mut data = dest.get(dir, name, None).unwrap();
    data[20] ^= 1;
    dest.put(dir, name, &data).unwrap();
}

#[test]
fn damaged_records_do_not_lock_the_backup() {
    let home = tempfile::tempdir().unwrap();
    let dest = two_backups(home.path());
    let key = open(&dest).keys.master_key().to_vec();
    let whole = open(&dest).blob_count();
    let indexes = dest.list(Dir::Index, true).unwrap();
    assert_eq!(indexes.len(), 2);
    let oldest = open(&dest).list_snapshots().unwrap()[0].id.clone();
    damage(&dest, Dir::Index, &indexes[0].name);
    damage(&dest, Dir::Snapshots, &oldest);

    // It opens, with the password or the stored key, and says what is wrong.
    let stored = Credential::MasterKey(key.into());
    Repository::open(dest.clone(), &stored, Options::default()).unwrap();
    let report = quick(&dest);
    assert_eq!((report.damaged_index.len(), report.damaged_snapshots.clone()), (1, vec![oldest]), "{report:?}");
    let mut repo = open(&dest);
    assert_eq!(repo.list_snapshots().unwrap().len(), 1);
    // Nothing is removed on half the records.
    assert!(prune(&mut repo, 0.5).is_err());

    assert_eq!(repair(&mut repo, &report).unwrap(), 2);
    assert_eq!(open(&dest).blob_count(), whole, "the index is rebuilt from the packs");
    assert!(quick(&dest).ok());
    prune(&mut open(&dest), 0.5).unwrap();
    assert!(check(&open(&dest), true, None, &mut |_| {}).unwrap().ok());

    // The same with the index files gone.
    for index in dest.list(Dir::Index, true).unwrap() {
        dest.trash(Dir::Index, &index.name).unwrap();
    }
    let report = quick(&dest);
    assert!(!report.ok());
    repair(&mut open(&dest), &report).unwrap();
    assert!(check(&open(&dest), true, None, &mut |_| {}).unwrap().ok());

    // A wrong key still opens nothing.
    let wrong = Credential::MasterKey(vec![1u8; 32].into());
    assert!(matches!(Repository::open(dest.clone(), &wrong, Options::default()), Err(xkyhold_core::Error::WrongKey)));
}

#[test]
fn a_pack_cut_short_is_seen_by_the_quick_check() {
    let home = tempfile::tempdir().unwrap();
    let dest = two_backups(home.path());
    for pack in dest.list(Dir::Packs, true).unwrap() {
        let data = dest.get(Dir::Packs, &pack.name, None).unwrap();
        for cut in [&data[..0], &data[..data.len() / 2]] {
            dest.put(Dir::Packs, &pack.name, cut).unwrap();
            assert_eq!(quick(&dest).damaged_packs, std::slice::from_ref(&pack.name));
        }
        dest.put(Dir::Packs, &pack.name, &data).unwrap();
    }
    assert!(quick(&dest).ok());
}

#[test]
fn a_damaged_pack_loses_only_what_was_hit() {
    let home = tempfile::tempdir().unwrap();
    for i in 0..60 {
        std::fs::write(home.path().join(format!("f{i:02}")), format!("file number {i}")).unwrap();
    }
    let dest = two_backups(home.path());
    let good = open(&dest);
    let files = good.packs().into_iter().max_by_key(|(_, blobs)| blobs.len()).unwrap();
    let hit = files.1.iter().max_by_key(|b| b.offset).unwrap();
    let mut data = dest.get(Dir::Packs, &files.0, None).unwrap();
    data[hit.offset as usize + 5] ^= 1;
    dest.put(Dir::Packs, &files.0, &data).unwrap();

    let restored = || {
        let repo = open(&dest);
        let snapshot = repo.list_snapshots().unwrap().pop().unwrap();
        let entries = repo.load_tree(&snapshot.roots[0].tree).unwrap();
        let out = tempfile::tempdir().unwrap();
        restore(&repo, &entries, out.path(), &RestoreOptions::default(), &mut |_| {}).unwrap().failed
    };
    assert_eq!(restored(), 1, "the other files are still good");
    let report = check(&open(&dest), true, None, &mut |_| {}).unwrap();
    assert_eq!((report.damaged_packs.len(), report.damaged_blobs), (1, 1));
    assert_eq!(repair(&mut open(&dest), &report).unwrap(), 1);
    assert_eq!(restored(), 1, "and stay in the backup once repaired");
    assert!(quick(&dest).damaged_packs.is_empty());
}
