//! Telling the person when files went missing, and retention that respects
//! every computer.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use xkyhold_core::backup::{BackupOptions, backup};
use xkyhold_core::crypto::Argon2Params;
use xkyhold_core::destination::MemoryDestination;
use xkyhold_core::losses::losses;
use xkyhold_core::prune::forget_older;
use xkyhold_core::repo::{Options, Repository};
use xkyhold_core::rules::Exclusions;
use xkyhold_core::snapshot::Snapshot;
use xkyhold_core::time::parse_iso;

const FAST: Argon2Params = Argon2Params { memory_kib: 1024, iterations: 1, parallelism: 1 };
type Repo = Repository<Arc<MemoryDestination>>;

fn repo() -> Repo {
    let dest = Arc::new(MemoryDestination::default());
    Repository::create(dest, "pw", FAST, "t".into(), Options::default()).unwrap().0
}

fn save(repo: &mut Repo, home: &Path, device: &str, time: &str, presets: &[&str]) -> Snapshot {
    let mut o = BackupOptions::new(device.into(), time.into());
    o.mount_points = Some(HashSet::new());
    o.exclusions = Exclusions { presets: presets.iter().map(|p| p.to_string()).collect(), ..Exclusions::default() };
    backup(repo, home, o, &mut |_| {}).unwrap()
}

fn fill(dir: &Path, n: usize) {
    std::fs::create_dir_all(dir).unwrap();
    for i in 0..n {
        std::fs::write(dir.join(format!("f{i}")), format!("{}{i}", dir.display())).unwrap();
    }
}

fn paths(repo: &Repo, a: &Snapshot, b: &Snapshot) -> Vec<(String, u64)> {
    losses(repo, a, b).unwrap().into_iter().map(|l| (l.path, l.files)).collect()
}

#[test]
fn a_folder_that_emptied_is_told() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    fill(&h.join("Documents/work"), 150);
    fill(&h.join("code/big"), 900);
    fill(&h.join(".config/app/Data"), 300);
    let mut repo = repo();
    let a = save(&mut repo, h, "pc", "2026-12-01T10:00:00.000Z", &[]);
    assert!(losses(&repo, &a, &a).unwrap().is_empty());

    // Documents emptied: 11 % of the backup, but all of a folder of theirs.
    std::fs::remove_dir_all(h.join("Documents/work")).unwrap();
    let b = save(&mut repo, h, "pc", "2026-12-02T10:00:00.000Z", &[]);
    assert_eq!(paths(&repo, &a, &b), [("Documents".to_owned(), 150)]);
    // Coming back is not a loss.
    assert!(losses(&repo, &b, &a).unwrap().is_empty());

    // A folder renamed next to it loses nothing overall there.
    std::fs::rename(h.join("code/big"), h.join("code/huge")).unwrap();
    // A hidden folder that shrank by itself is everyday (caches).
    std::fs::remove_dir_all(h.join(".config/app/Data")).unwrap();
    let c = save(&mut repo, h, "pc", "2026-12-03T10:00:00.000Z", &[]);
    assert!(losses(&repo, &b, &c).unwrap().is_empty());

    // Most of the backup gone: said wherever it was.
    std::fs::remove_dir_all(h.join("code/huge")).unwrap();
    let d = save(&mut repo, h, "pc", "2026-12-04T10:00:00.000Z", &[]);
    assert_eq!(paths(&repo, &c, &d), [("code/huge".to_owned(), 900)]);
}

#[test]
fn loose_files_that_went_missing_are_told() {
    let home = tempfile::tempdir().unwrap();
    let h = home.path();
    fill(&h.join("Photos"), 300);
    fill(&h.join("Notes"), 150);
    fill(&h.join("Music/album"), 200);
    fill(h, 120);
    let mut repo = repo();
    let a = save(&mut repo, h, "pc", "2026-12-01T10:00:00.000Z", &[]);
    for f in std::fs::read_dir(h.join("Photos")).unwrap() {
        std::fs::remove_file(f.unwrap().path()).unwrap();
    }
    for i in 0..120 {
        std::fs::remove_file(h.join(format!("f{i}"))).unwrap();
    }
    // Put in order, not lost.
    std::fs::rename(h.join("Notes"), h.join("old")).unwrap();
    std::fs::create_dir(h.join("Notes")).unwrap();
    std::fs::rename(h.join("old"), h.join("Notes/2025")).unwrap();
    let b = save(&mut repo, h, "pc", "2026-12-02T10:00:00.000Z", &[]);
    assert_eq!(paths(&repo, &a, &b), [("Photos".to_owned(), 300), (String::new(), 120)]);
}

#[test]
fn fewer_files_on_purpose_is_not_a_loss() {
    let home = tempfile::tempdir().unwrap();
    fill(&home.path().join("Downloads"), 400);
    fill(&home.path().join("Music"), 20);
    let mut repo = repo();
    let a = save(&mut repo, home.path(), "pc", "2026-12-01T10:00:00.000Z", &[]);
    // The rules changed: the person left Downloads out.
    let b = save(&mut repo, home.path(), "pc", "2026-12-02T10:00:00.000Z", &["downloads"]);
    assert!(b.stats.files < a.stats.files);
    assert!(losses(&repo, &a, &b).unwrap().is_empty());
    // A handful of files is everyday work.
    std::fs::remove_dir_all(home.path().join("Music")).unwrap();
    let c = save(&mut repo, home.path(), "pc", "2026-12-03T10:00:00.000Z", &["downloads"]);
    assert!(losses(&repo, &b, &c).unwrap().is_empty());
}

#[test]
fn retention_keeps_the_newest_of_every_computer_and_home() {
    let (one, two) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    std::fs::write(one.path().join("f"), "1").unwrap();
    std::fs::write(two.path().join("f"), "2").unwrap();
    let mut repo = repo();
    for (home, device, time) in [
        (&one, "laptop", "2026-01-10T10:00:00.000Z"),
        (&one, "laptop", "2026-02-10T10:00:00.000Z"),
        (&two, "pc", "2026-03-10T10:00:00.000Z"),
        (&one, "pc", "2026-12-01T10:00:00.000Z"),
        (&one, "pc", "2026-12-20T10:00:00.000Z"),
    ] {
        save(&mut repo, home.path(), device, time, &[]);
    }
    let removed = forget_older(&repo, parse_iso("2026-06-20T00:00:00.000Z").unwrap()).unwrap();
    assert_eq!(removed, 1);
    let left: Vec<_> =
        repo.list_snapshots().unwrap().into_iter().map(|s| format!("{} {}", s.device, &s.time[..10])).collect();
    // The laptop that has been off since February, and the other person on
    // the pc, both keep their last backup.
    assert_eq!(left, ["laptop 2026-02-10", "pc 2026-03-10", "pc 2026-12-01", "pc 2026-12-20"]);
}
