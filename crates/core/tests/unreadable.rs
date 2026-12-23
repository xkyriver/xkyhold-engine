//! Items that cannot be read are counted, named, and do not stop a backup.
#![cfg(unix)]

use std::collections::HashSet;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;

use xkyhold_core::backup::{BackupOptions, IssueKind, Progress, UNREADABLE_KEPT, backup};
use xkyhold_core::crypto::Argon2Params;
use xkyhold_core::destination::MemoryDestination;
use xkyhold_core::repo::{Options, Repository};

const FAST: Argon2Params = Argon2Params { memory_kib: 1024, iterations: 1, parallelism: 1 };

fn run(home: &Path) -> (Progress, u64) {
    let (mut repo, _) =
        Repository::create(Arc::new(MemoryDestination::default()), "pw", FAST, "t".into(), Options::default()).unwrap();
    let mut o = BackupOptions::new("pc".into(), "2026-12-23T10:00:00.000Z".into());
    o.mount_points = Some(HashSet::new());
    let mut last = Progress::default();
    let snap = backup(&mut repo, home, o, &mut |p| last = p.clone()).unwrap();
    assert_eq!(snap.stats.skipped, last.skipped, "the last report has the final count");
    (last, snap.stats.files)
}

fn named(p: &Progress) -> Vec<&str> {
    p.issues.iter().filter(|i| i.kind == IssueKind::Unreadable).map(|i| i.path.as_str()).collect()
}

fn lock(path: &Path) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o000)).unwrap();
}

#[test]
fn unreadable_items_are_named() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    std::fs::create_dir_all(h.join("img/etc")).unwrap();
    std::fs::create_dir(h.join("closed")).unwrap();
    std::fs::write(h.join("closed/x"), b"x").unwrap();
    std::fs::write(h.join("img/etc/passwd"), b"open").unwrap();
    std::fs::write(h.join("img/etc/shadow"), b"locked").unwrap();
    lock(&h.join("img/etc/shadow"));
    lock(&h.join("closed"));

    let (progress, files) = run(h);
    // So the temporary folder can be removed.
    std::fs::set_permissions(h.join("closed"), std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(named(&progress), ["closed", "img/etc/shadow"]);
    assert_eq!((progress.skipped, files), (2, 1));
}

#[test]
fn only_the_first_ones_are_named_but_all_are_counted() {
    let home = tempfile::tempdir().unwrap();
    for i in 0..UNREADABLE_KEPT + 5 {
        let f = home.path().join(format!("f{i:03}"));
        std::fs::write(&f, b"x").unwrap();
        lock(&f);
    }
    let (progress, _) = run(home.path());
    assert_eq!(named(&progress).len(), UNREADABLE_KEPT);
    assert_eq!(progress.skipped, UNREADABLE_KEPT as u64 + 5);
}
