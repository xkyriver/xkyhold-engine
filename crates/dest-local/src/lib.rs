//! A repository in a local folder: an external disk, a mounted NAS
//! (FORMAT-v2.md section 9). Same layout as in Drive. Writes are atomic
//! (temporary name, `fsync`, rename, folder `fsync`); "delete" moves the
//! object into `trash/<dir>/` inside the repository.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use xkyhold_core::crypto::random_id;
use xkyhold_core::destination::{Destination, Dir, StoredObject};
use xkyhold_core::{Error, Result};

const TEMP_PREFIX: &str = ".tmp-";
const CONFIG: &str = xkyhold_core::repo::CONFIG;
pub const TRASH: &str = "trash";
pub const TRASH_DAYS: u64 = 30;

pub struct LocalFolder {
    root: PathBuf,
}

/// Object names are hex ids, or `config`; anything else is refused so a
/// name can never reach outside the repository folder.
fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty() && name.len() <= 128 && name.bytes().all(|b| b.is_ascii_alphanumeric());
    if ok { Ok(()) } else { Err(Error::Format(format!("invalid object name {name:?}"))) }
}

#[cfg(not(windows))]
fn sync_dir(path: &Path) -> Result<()> {
    File::open(path)?.sync_all()?;
    Ok(())
}

/// Windows cannot flush a folder; the rename of a flushed file stands in
/// for it (FORMAT-v2-windows.md 7).
#[cfg(windows)]
fn sync_dir(_path: &Path) -> Result<()> {
    Ok(())
}

impl LocalFolder {
    /// The repository folder; created on the first write.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Fails when the repository is not there: a disk that was unplugged
    /// while the app had it open. Without this, a backup would make the
    /// folder again on the wrong disk and call itself done.
    fn present(&self) -> Result<()> {
        if self.root.join(CONFIG).try_exists()? { Ok(()) } else { Err(Error::NotFound(format!("/{CONFIG}"))) }
    }

    fn dir(&self, dir: Dir) -> PathBuf {
        match dir {
            Dir::Root => self.root.clone(),
            other => self.root.join(other.as_str()),
        }
    }

    /// Removes objects that have been in the trash for more than 30 days.
    pub fn empty_old_trash(&self) -> Result<usize> {
        let limit = SystemTime::now() - Duration::from_secs(TRASH_DAYS * 86_400);
        let mut removed = 0;
        let Ok(dirs) = fs::read_dir(self.root.join(TRASH)) else { return Ok(0) };
        for dir in dirs.flatten() {
            for item in fs::read_dir(dir.path())?.flatten() {
                if item.metadata()?.modified()? < limit {
                    fs::remove_file(item.path())?;
                    removed += 1;
                }
            }
        }
        Ok(removed)
    }
}

impl Destination for LocalFolder {
    fn put(&self, dir: Dir, name: &str, data: &[u8]) -> Result<()> {
        check_name(name)?;
        if dir != Dir::Root {
            self.present()?;
        }
        let folder = self.dir(dir);
        fs::create_dir_all(&folder)?;
        let temp = folder.join(format!("{TEMP_PREFIX}{}", random_id()));
        let written = (|| {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&temp)?;
            file.write_all(data)?;
            file.sync_all()?;
            fs::rename(&temp, folder.join(name))?;
            sync_dir(&folder)
        })();
        if written.is_err() {
            let _ = fs::remove_file(&temp);
        }
        written
    }

    fn get(&self, dir: Dir, name: &str, range: Option<(u64, u64)>) -> Result<Vec<u8>> {
        check_name(name)?;
        let path = self.dir(dir).join(name);
        let mut file = match File::open(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::NotFound(format!("{}/{name}", dir.as_str())));
            }
            other => other?,
        };
        let mut out = Vec::new();
        match range {
            None => {
                file.read_to_end(&mut out)?;
            }
            Some((offset, length)) => {
                file.seek(SeekFrom::Start(offset))?;
                file.take(length).read_to_end(&mut out)?;
            }
        }
        Ok(out)
    }

    fn list(&self, dir: Dir, _fresh: bool) -> Result<Vec<StoredObject>> {
        let entries = match fs::read_dir(self.dir(dir)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.present()?;
                return Ok(Vec::new());
            }
            other => other?,
        };
        let mut out = Vec::new();
        for item in entries {
            let item = item?;
            let Ok(name) = item.file_name().into_string() else { continue };
            let md = item.metadata()?;
            if !md.is_file() || name.starts_with(TEMP_PREFIX) || check_name(&name).is_err() {
                continue;
            }
            out.push(StoredObject { name, size: md.len(), sha256: None });
        }
        Ok(out)
    }

    fn trash(&self, dir: Dir, name: &str) -> Result<()> {
        check_name(name)?;
        self.present()?;
        let source = self.dir(dir).join(name);
        let bin = self.root.join(TRASH).join(if dir == Dir::Root { "root" } else { dir.as_str() });
        fs::create_dir_all(&bin)?;
        let mut target = bin.join(name);
        if target.exists() {
            target = bin.join(format!("{name}-{}", random_id()));
        }
        match fs::rename(&source, &target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Err(Error::NotFound(format!("{}/{name}", dir.as_str())));
            }
            other => other?,
        }
        // The trash keeps objects for 30 days from now.
        File::options().write(true).open(&target)?.set_modified(SystemTime::now())?;
        sync_dir(&bin)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects_round_trip_and_trash_keeps_them() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = LocalFolder::new(tmp.path().join("XkyHold/test"));
        dest.put(Dir::Root, "config", b"{}").unwrap();
        assert!(dest.list(Dir::Packs, true).unwrap().is_empty());
        dest.put(Dir::Packs, "abc123", b"0123456789").unwrap();
        assert_eq!(dest.get(Dir::Packs, "abc123", Some((2, 3))).unwrap(), b"234");
        assert_eq!(dest.get(Dir::Root, "config", None).unwrap(), b"{}");
        assert_eq!(dest.list(Dir::Packs, true).unwrap()[0].size, 10);
        dest.trash(Dir::Packs, "abc123").unwrap();
        assert!(dest.list(Dir::Packs, true).unwrap().is_empty());
        assert!(tmp.path().join("XkyHold/test/trash/packs/abc123").exists());
        assert_eq!(dest.empty_old_trash().unwrap(), 0, "kept for 30 days");
        assert_eq!(dest.get(Dir::Packs, "abc123", None).unwrap_err().kind(), "not-found");
    }

    #[test]
    fn an_unplugged_disk_is_not_written_over() {
        use xkyhold_core::crypto::Argon2Params;
        use xkyhold_core::pack::BlobType;
        use xkyhold_core::repo::{Options, Repository};
        let tmp = tempfile::tempdir().unwrap();
        let (disk, away) = (tmp.path().join("disk"), tmp.path().join("away"));
        let fast = Argon2Params { memory_kib: 1024, iterations: 1, parallelism: 1 };
        let dest = LocalFolder::new(disk.join("backup"));
        let (mut repo, _) = Repository::create(dest, "pw", fast, "t".into(), Options::default()).unwrap();
        repo.save_blob(BlobType::Data, b"first").unwrap();
        repo.flush().unwrap();
        repo.confirm().unwrap();
        // Gone with its folder, and then with the empty mount point left.
        fs::rename(&disk, &away).unwrap();
        for _ in 0..2 {
            assert_eq!(repo.confirm().unwrap_err().kind(), "not-found");
            assert!(repo.load_index().is_err());
            assert!(xkyhold_core::check::check(&repo, false, None, &mut |_| {}).is_err());
            assert!(xkyhold_core::prune::prune(&mut repo, 0.5).is_err());
            let saved = repo.save_blob(BlobType::Data, b"second").and_then(|_| repo.flush());
            assert!(saved.is_err());
            repo.abandon();
            assert!(!disk.join("backup/packs").exists());
            fs::create_dir_all(disk.join("backup")).unwrap();
        }
        fs::remove_dir_all(&disk).unwrap();
        fs::rename(&away, &disk).unwrap();
        repo.confirm().unwrap();
        repo.save_blob(BlobType::Data, b"second").unwrap();
        repo.flush().unwrap();
    }

    #[test]
    fn names_cannot_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let dest = LocalFolder::new(tmp.path());
        for bad in ["../x", "a/b", "", ".tmp-x"] {
            assert!(dest.put(Dir::Packs, bad, b"x").is_err(), "{bad}");
        }
    }
}
