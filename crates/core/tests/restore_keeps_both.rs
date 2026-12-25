//! "Keep both" never puts two items of a backup under one name.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use xkyhold_core::backup::{BackupOptions, backup};
use xkyhold_core::crypto::Argon2Params;
use xkyhold_core::destination::MemoryDestination;
use xkyhold_core::repo::{Options, Repository};
use xkyhold_core::restore::{Conflict, RestoreOptions, restore};

const FAST: Argon2Params = Argon2Params { memory_kib: 1024, iterations: 1, parallelism: 1 };

fn listing(dir: &Path) -> BTreeMap<String, String> {
    let read = |e: std::io::Result<std::fs::DirEntry>| {
        let e = e.unwrap();
        let text = if e.path().is_dir() { format!("{:?}", listing(&e.path())) } else { String::new() };
        let text = if text.is_empty() { std::fs::read_to_string(e.path()).unwrap() } else { text };
        (e.file_name().into_string().unwrap(), text)
    };
    std::fs::read_dir(dir).unwrap().map(read).collect()
}

#[test]
fn two_items_never_take_the_same_new_name() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, to) = (tmp.path().join("home"), tmp.path().join("to"));
    // An earlier restore left "(restored)" copies, which were backed up too.
    let long = |end: &str| format!("{}{end}", "n".repeat(250));
    let files = ["a.txt".into(), "a (restored).txt".into(), long("1"), long("2")];
    std::fs::create_dir_all(home.join("d (restored)")).unwrap();
    std::fs::create_dir(home.join("d")).unwrap();
    std::fs::write(home.join("d/in"), "first").unwrap();
    std::fs::write(home.join("d (restored)/in"), "second").unwrap();
    std::fs::create_dir(&to).unwrap();
    for name in &files {
        std::fs::write(home.join(name), name).unwrap();
    }
    let mut repo =
        Repository::create(MemoryDestination::default(), "pw", FAST, "t".into(), Options::default()).unwrap().0;
    let mut o = BackupOptions::new("pc".into(), "2026-01-01T00:00:00.000Z".into());
    o.mount_points = Some(HashSet::new());
    let snap = backup(&mut repo, &home, o, &mut |_| {}).unwrap();
    let entries = repo.load_tree(&snap.roots[0].tree).unwrap();

    // In the target, a file is where the folder "d" goes.
    for name in ["a.txt", "d", &files[2], &files[3]] {
        std::fs::write(to.join(name), "mine").unwrap();
    }
    let options = RestoreOptions { conflict: Conflict::KeepBoth, cancel: None };
    let report = restore(&repo, &entries, &to, &options, &mut |_| {}).unwrap();
    assert_eq!((report.files, report.folders, report.failed), (6, 2, 0), "{report:?}");
    let there = listing(&to);
    assert_eq!(there.values().filter(|v| *v == "mine").count(), 4);
    for name in &files {
        assert!(there.values().any(|v| v == name), "{name} was lost: {there:?}");
    }
    assert_eq!(there.len(), 10, "{there:?}");
}
