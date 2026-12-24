//! A restore gives back everything it can, and names what it could not.
#![cfg(unix)]

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use xkyhold_core::backup::{BackupOptions, backup};
use xkyhold_core::crypto::{Argon2Params, Credential};
use xkyhold_core::destination::{Destination, Dir, MemoryDestination};
use xkyhold_core::repo::{Options, Repository};
use xkyhold_core::restore::{Conflict, RestoreOptions, RestoreReport, restore};

const FAST: Argon2Params = Argon2Params { memory_kib: 1024, iterations: 1, parallelism: 1 };

fn save(dest: &Arc<MemoryDestination>, home: &Path, day: u32) {
    let mut repo = open(dest);
    let mut o = BackupOptions::new("pc".into(), format!("2026-01-{day:02}T00:00:00.000Z"));
    o.mount_points = Some(HashSet::new());
    backup(&mut repo, home, o, &mut |_| {}).unwrap();
}

fn open(dest: &Arc<MemoryDestination>) -> Repository<Arc<MemoryDestination>> {
    Repository::open(dest.clone(), &Credential::Password("pw".to_owned().into()), Options::default()).unwrap()
}

fn back(dest: &Arc<MemoryDestination>, to: &Path, conflict: Conflict) -> RestoreReport {
    let repo = open(dest);
    let snap = repo.list_snapshots().unwrap().pop().unwrap();
    let entries = repo.load_tree(&snap.roots[0].tree).unwrap();
    restore(&repo, &entries, to, &RestoreOptions { conflict, cancel: None }, &mut |_| {}).unwrap()
}

#[test]
fn lost_data_costs_only_its_own_files() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, to) = (tmp.path().join("home"), tmp.path().join("to"));
    std::fs::create_dir_all(home.join("d")).unwrap();
    std::fs::create_dir(&to).unwrap();
    for i in 0..20 {
        std::fs::write(home.join(format!("d/{i}")), format!("first {i}")).unwrap();
    }
    let dest = Arc::new(MemoryDestination::default());
    Repository::create(dest.clone(), "pw", FAST, "t".into(), Options::default()).unwrap();
    save(&dest, &home, 1);
    let first: HashSet<String> = dest.list(Dir::Packs, true).unwrap().into_iter().map(|p| p.name).collect();
    std::fs::write(home.join("d/lost"), "second").unwrap();
    std::fs::create_dir(home.join("z")).unwrap();
    std::fs::write(home.join("z/after"), "first 1").unwrap();
    save(&dest, &home, 2);
    // Of the second backup's packs, the one with data is lost; the one with
    // folder lists is needed to find the rest.
    let repo = open(&dest);
    let snap = repo.list_snapshots().unwrap().pop().unwrap();
    for pack in dest.list(Dir::Packs, true).unwrap().into_iter().filter(|p| !first.contains(&p.name)) {
        let data = dest.get(Dir::Packs, &pack.name, None).unwrap();
        dest.trash(Dir::Packs, &pack.name).unwrap();
        if open(&dest).load_tree(&snap.roots[0].tree).is_err() {
            dest.put(Dir::Packs, &pack.name, &data).unwrap();
        }
    }
    // What is already there stays when its replacement cannot be read.
    std::fs::create_dir(to.join("d")).unwrap();
    std::fs::write(to.join("d/lost"), "mine").unwrap();
    let report = back(&dest, &to, Conflict::Replace);
    assert_eq!((report.files, report.failed), (21, 1), "{report:?}");
    assert_eq!(report.failures[0].0, "d/lost");
    assert_eq!(std::fs::read(to.join("d/lost")).unwrap(), b"mine");
    assert_eq!(std::fs::read(to.join("z/after")).unwrap(), b"first 1");
    assert_eq!(std::fs::read_dir(to.join("d")).unwrap().count(), 21, "no temporary files left");
}

#[test]
fn a_folder_that_refuses_writing_does_not_stop_the_rest() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, to) = (tmp.path().join("home"), tmp.path().join("to"));
    std::fs::create_dir_all(home.join("a")).unwrap();
    std::fs::create_dir(&to).unwrap();
    std::fs::write(home.join("a/f"), "f").unwrap();
    std::fs::write(home.join("z"), "z").unwrap();
    let ro = |p: &Path, mode| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    ro(&home.join("a"), 0o555);
    let long = "n".repeat(255);
    std::fs::write(home.join(&long), "long").unwrap();
    let dest = Arc::new(MemoryDestination::default());
    Repository::create(dest.clone(), "pw", FAST, "t".into(), Options::default()).unwrap();
    save(&dest, &home, 1);
    assert_eq!(back(&dest, &to, Conflict::KeepBoth).failed, 0);
    // The second time, "a" is there and is read-only.
    let again = back(&dest, &to, Conflict::KeepBoth);
    assert_eq!((again.files, again.failed), (2, 1), "{again:?}");
    assert_eq!(again.failures[0].0, "a/f");
    assert!(to.join("z (restored)").exists());
    assert!(to.join(format!("{} (restored)", "n".repeat(244))).exists());
    ro(&home.join("a"), 0o755);
    ro(&to.join("a"), 0o755);
}

#[test]
fn read_only_items_keep_their_attributes() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, to) = (tmp.path().join("home"), tmp.path().join("to"));
    std::fs::create_dir(&home).unwrap();
    std::fs::create_dir(&to).unwrap();
    std::fs::write(home.join("f"), "f").unwrap();
    let set = rustix::fs::setxattr(home.join("f"), "user.tag", b"v", rustix::fs::XattrFlags::empty());
    if set.is_err() {
        return; // this file system has none
    }
    std::fs::set_permissions(home.join("f"), std::fs::Permissions::from_mode(0o444)).unwrap();
    let dest = Arc::new(MemoryDestination::default());
    Repository::create(dest.clone(), "pw", FAST, "t".into(), Options::default()).unwrap();
    save(&dest, &home, 1);
    assert_eq!(back(&dest, &to, Conflict::Skip).xattr_failures, 0);
    let mut value = [0u8; 8];
    assert_eq!(rustix::fs::getxattr(to.join("f"), "user.tag", &mut value[..]).unwrap(), 1);
    assert_eq!(std::fs::metadata(to.join("f")).unwrap().permissions().mode() & 0o777, 0o444);
}
