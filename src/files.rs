//! Reads, writes, moves and deletes files, and locks the folder of a CA.
//! Only this module changes files, so the command panel shows every change
//! (`clippy.toml` watches over it).
#![allow(clippy::disallowed_methods)]

use crate::journal;
use anyhow::{Context, Result, bail};
use std::fs::{File, TryLockError};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tempfile::NamedTempFile;

/// Access rights of files that anyone may read.
pub const PUBLIC: u32 = 0o644;
/// Access rights of files for the owner only.
pub const PRIVATE: u32 = 0o600;

/// Largest file with certificates, a request or settings.
pub const CERT_LIMIT: u64 = 4 << 20;
/// Largest database or revocation list.
pub const LIST_LIMIT: u64 = 64 << 20;

/// Reads an ordinary file that is not larger than the limit.
pub fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let cannot = || format!("Cannot read {}", path.display());
    let info = std::fs::metadata(path).with_context(cannot)?;
    if !info.is_file() {
        bail!("{} is not a file", path.display());
    }
    let mut data = Vec::new();
    if info.len() <= limit {
        let file = File::open(path).with_context(cannot)?;
        // The file may grow while it is being read.
        file.take(limit + 1)
            .read_to_end(&mut data)
            .with_context(cannot)?;
    }
    if info.len() > limit || data.len() as u64 > limit {
        bail!("{} is too large", path.display());
    }
    Ok(data)
}

/// Lock of a CA folder. It is released when the value is dropped.
pub struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // Closing the file is not enough: a program that is just starting has a copy of it.
        self.0.unlock().ok();
    }
}

/// Keeps other copies of the app away from a CA until the result is dropped.
/// It works through the folder itself, so no file appears in it.
pub fn lock(dir: &Path, wait: Duration) -> Result<Lock> {
    let file = File::open(dir).with_context(|| format!("Cannot open {}", dir.display()))?;
    let end = Instant::now() + wait;
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Lock(file)),
            Err(TryLockError::WouldBlock) if Instant::now() < end => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(TryLockError::WouldBlock) => {
                bail!("Another copy of the app is working with this CA")
            }
            // Some network folders have no locks.
            Err(TryLockError::Error(_)) => return Ok(Lock(file)),
        }
    }
}

/// Makes a change and records its result. The title gets the name of the file.
fn record<T>(
    title: &str,
    path: &Path,
    what: &str,
    change: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let result = change();
    let problem = result.as_ref().err().map(|e| format!("{e:#}"));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    journal::note(&format!("{title} {name}"), what, problem);
    result
}

/// Writes a file through a temporary one, so it is never half-written.
pub fn write(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let what = format!("Write {} (mode {mode:o})", path.display());
    record("write", path, &what, || {
        let dir = path.parent().context("The path has no folder")?;
        let mut tmp = NamedTempFile::new_in(dir)
            .with_context(|| format!("Cannot write to {}", dir.display()))?;
        tmp.write_all(data)?;
        tmp.as_file()
            .set_permissions(PermissionsExt::from_mode(mode))?;
        tmp.as_file().sync_all()?;
        tmp.persist(path)
            .with_context(|| format!("Cannot write {}", path.display()))?;
        Ok(())
    })
}

/// File for [`write_set`].
pub struct NewFile<'a> {
    pub path: PathBuf,
    pub data: &'a [u8],
    pub mode: u32,
}

/// Writes several files: all of them or none.
/// Without `replace` an existing file is an error.
pub fn write_set(files: &[NewFile], replace: bool) -> Result<()> {
    // First all the data goes to temporary files, so a full disk changes nothing.
    let ready = prepare(files)?;
    commit(files, ready, replace)
}

/// Writes temporary files next to the final ones.
fn prepare(files: &[NewFile]) -> Result<Vec<NamedTempFile>> {
    let one = |file: &NewFile| {
        if file.path.is_dir() {
            bail!("{} is a folder", file.path.display());
        }
        let dir = file.path.parent().context("The path has no folder")?;
        let mut tmp = NamedTempFile::new_in(dir)
            .with_context(|| format!("Cannot write to {}", dir.display()))?;
        tmp.write_all(file.data)
            .with_context(|| format!("Cannot write to {}", dir.display()))?;
        tmp.as_file()
            .set_permissions(PermissionsExt::from_mode(file.mode))?;
        tmp.as_file().sync_all()?;
        Ok(tmp)
    };
    files.iter().map(one).collect()
}

/// Puts the prepared files in place. After an error the old files come back.
fn commit(files: &[NewFile], ready: Vec<NamedTempFile>, replace: bool) -> Result<()> {
    // Final path and the old file under a temporary name, if there was one.
    let mut done: Vec<(&Path, Option<PathBuf>)> = Vec::new();
    let mut result = Ok(());
    for (file, tmp) in files.iter().zip(ready) {
        let path = file.path.as_path();
        let what = format!("Write {} (mode {:o})", path.display(), file.mode);
        result = record("write", path, &what, || {
            let old = path.symlink_metadata().is_ok();
            if old && !replace {
                bail!("{} already exists", path.display());
            }
            let mut name = tmp.path().as_os_str().to_owned();
            name.push(".old");
            let backup = old.then(|| PathBuf::from(name));
            if let Some(backup) = &backup {
                std::fs::rename(path, backup)
                    .with_context(|| format!("Cannot replace {}", path.display()))?;
            }
            done.push((path, backup));
            tmp.persist(path)
                .with_context(|| format!("Cannot write {}", path.display()))?;
            Ok(())
        });
        if result.is_err() {
            break;
        }
    }
    for (path, backup) in done.into_iter().rev() {
        match (&result, backup) {
            (Ok(()), Some(backup)) => std::fs::remove_file(backup).ok(),
            (Ok(()), None) => None,
            (Err(_), Some(backup)) => std::fs::rename(backup, path).ok(),
            (Err(_), None) => std::fs::remove_file(path).ok(),
        };
    }
    result
}

/// Leaves access to a file only for the owner.
pub fn protect(path: &Path) -> Result<()> {
    let what = format!("Set mode 600 for {}", path.display());
    record("protect", path, &what, || {
        std::fs::set_permissions(path, PermissionsExt::from_mode(PRIVATE))
            .with_context(|| format!("Cannot change {}", path.display()))
    })
}

/// Tells whether the access rights let other users read or change the file.
pub fn is_exposed(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|info| info.permissions().mode() & 0o077 != 0)
}

/// Writes data to a new temporary file, which is deleted together with the result.
pub fn temporary(suffix: &str, data: &[u8]) -> Result<NamedTempFile> {
    let mut tmp = tempfile::Builder::new()
        .prefix("cadesk-")
        .suffix(suffix)
        .tempfile()?;
    let what = format!("Write {} for the next command", tmp.path().display());
    let path = tmp.path().to_path_buf();
    record("write", &path, &what, || Ok(tmp.write_all(data)?))?;
    Ok(tmp)
}

/// Moves a file and creates the target folder. A missing file is not an error.
pub fn rename(from: &Path, to: &Path) -> Result<()> {
    if !from.exists() {
        return Ok(());
    }
    let what = format!("Move {} to {}", from.display(), to.display());
    record("move", from, &what, || {
        if let Some(dir) = to.parent().filter(|dir| !dir.exists()) {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, PermissionsExt::from_mode(0o700))?;
        }
        std::fs::rename(from, to).with_context(|| format!("Cannot move {}", from.display()))
    })
}

/// Deletes a file. A missing file is not an error.
pub fn remove(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    record(
        "delete",
        path,
        &format!("Delete {}", path.display()),
        || std::fs::remove_file(path).with_context(|| format!("Cannot delete {}", path.display())),
    )
}

/// Creates a folder for the owner only.
pub fn create_folder(path: &Path) -> Result<()> {
    let what = format!("Create {} (mode 700)", path.display());
    record("create", path, &what, || {
        std::fs::create_dir_all(path)
            .with_context(|| format!("Cannot create {}", path.display()))?;
        std::fs::set_permissions(path, PermissionsExt::from_mode(0o700))?;
        Ok(())
    })
}

/// Deletes a folder with everything inside. A missing folder is not an error.
pub fn remove_folder(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    record(
        "delete",
        path,
        &format!("Delete {}", path.display()),
        || {
            std::fs::remove_dir_all(path)
                .with_context(|| format!("Cannot delete {}", path.display()))
        },
    )
}

/// Renames a file that cannot be read, so that a new one can take its place.
/// The copy is "name.broken", then "name.broken-2" and so on.
pub fn set_aside(path: &Path) -> Result<()> {
    let copy = |number: u32| {
        let mut copy = path.as_os_str().to_owned();
        copy.push(".broken");
        if number > 1 {
            copy.push(format!("-{number}"));
        }
        PathBuf::from(copy)
    };
    let free = (1..1000).map(copy).find(|copy| !copy.exists());
    rename(path, &free.context("Too many damaged copies")?)
}

/// Copies of a .p12 file that Easy-RSA 3.2 makes as text. The name depends on the version.
pub fn p12_copies(pki: &Path, name: &str) -> [PathBuf; 2] {
    [
        pki.join(format!("inline/{name}-p12.inline")),
        pki.join(format!("inline/private/{name}.p12-inline")),
    ]
}

/// Files that Easy-RSA makes for OpenVPN. They contain a copy of the private key.
pub fn inline_copies(pki: &Path, name: &str) -> [PathBuf; 2] {
    [
        pki.join(format!("inline/{name}.inline")),
        pki.join(format!("inline/private/{name}.inline")),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(dir: &Path) -> Vec<NewFile<'static>> {
        let file = |(name, data): (&str, &'static [u8])| NewFile {
            path: dir.join(name),
            data,
            mode: PRIVATE,
        };
        [("a", &b"new a"[..]), ("b", b"new b"), ("c", b"new c")]
            .map(file)
            .into()
    }

    fn names(dir: &Path) -> Vec<String> {
        let name = |e: std::io::Result<std::fs::DirEntry>| e.unwrap().file_name();
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| name(e).into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    /// An error at any step brings the old files back.
    #[test]
    fn set_is_written_completely_or_not_at_all() {
        for (broken, replace) in [("a", true), ("b", true), ("c", true), ("c", false)] {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path();
            if replace {
                std::fs::write(dir.join("a"), "old a").unwrap();
            }
            let files = set(dir);
            let mut ready = prepare(&files).unwrap();
            // Another program gets in the way at the last moment.
            let index = files.iter().position(|f| f.path.ends_with(broken)).unwrap();
            if replace {
                std::fs::remove_file(ready[index].path()).unwrap();
            } else {
                std::fs::write(dir.join(broken), "theirs").unwrap();
            }
            assert!(commit(&files, std::mem::take(&mut ready), replace).is_err());
            let left = if replace { "a" } else { "c" };
            assert_eq!(names(dir), [left], "{broken}");
            let text = std::fs::read_to_string(dir.join(left)).unwrap();
            assert_eq!(text, if replace { "old a" } else { "theirs" });
        }
    }

    #[test]
    fn set_replaces_old_files() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("b"), "old b").unwrap();
        assert!(write_set(&set(tmp.path()), false).is_err());
        assert_eq!(names(tmp.path()), ["b"]);
        write_set(&set(tmp.path()), true).unwrap();
        assert_eq!(names(tmp.path()), ["a", "b", "c"]);
        assert!(!is_exposed(&tmp.path().join("b")));
    }

    #[test]
    fn large_and_special_files_are_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("big");
        File::create(&path)
            .unwrap()
            .set_len(CERT_LIMIT + 1)
            .unwrap();
        let error = format!("{:#}", read(&path, CERT_LIMIT).unwrap_err());
        assert!(error.contains("too large"), "{error}");
        assert!(read(Path::new("/dev/zero"), CERT_LIMIT).is_err());
        assert!(read(tmp.path(), CERT_LIMIT).is_err());
    }

    /// A starting program copies open files for a moment. The lock must not stay in the copy.
    #[test]
    fn lock_is_released_while_programs_start() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let tmp = tempfile::tempdir().unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let cmd = std::process::Command::new("true");
                        crate::process::run_logged(cmd, "true", Duration::from_secs(5)).unwrap();
                    }
                });
            }
            let failed = (0..3000)
                .filter(|_| lock(tmp.path(), Duration::ZERO).is_err())
                .count();
            stop.store(true, Ordering::Relaxed);
            assert_eq!(failed, 0);
        });
    }

    #[test]
    fn second_lock_waits() {
        let tmp = tempfile::tempdir().unwrap();
        let first = lock(tmp.path(), Duration::ZERO).unwrap();
        let error = lock(tmp.path(), Duration::from_millis(100)).err().unwrap();
        assert!(error.to_string().contains("Another copy"));
        drop(first);
        lock(tmp.path(), Duration::ZERO).unwrap();
    }
}
