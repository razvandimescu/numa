//! Tiny JSON-file persistence helpers shared by the stores that mirror a
//! config layer to disk (`service_store`, `domain_list`). Read/write only —
//! each store owns its own config-vs-user merge policy. Best-effort: a missing
//! or corrupt file logs and yields an empty load rather than aborting startup.

use std::ffi::OsString;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

use log::warn;
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Load a `Vec<T>` from a JSON file, or an empty vec if the file is absent,
/// unreadable, or unparseable (the latter two are logged).
pub fn load_json_vec<T: DeserializeOwned>(path: &Path) -> Vec<T> {
    if !path.exists() {
        return Vec::new();
    }
    match std::fs::read_to_string(path) {
        Ok(contents) => serde_json::from_str(&contents).unwrap_or_else(|e| {
            warn!("failed to parse {path:?}: {e}");
            Vec::new()
        }),
        Err(e) => {
            warn!("failed to read {path:?}: {e}");
            Vec::new()
        }
    }
}

/// Serialize `value` as pretty JSON to `path`, creating parent dirs. Written
/// via temp file + rename so a crash mid-write never truncates the previous
/// contents. Failures are logged, not propagated.
pub fn save_json<T: Serialize>(path: &Path, value: &T) {
    let saved = AtomicFile::create(path).and_then(|mut new| {
        serde_json::to_writer_pretty(&mut new.file, value)?;
        new.commit()
    });
    if let Err(e) = saved {
        warn!("failed to write {path:?}: {e}");
    }
}

/// `create_new` so a concurrent writer can't be clobbered, and 0600 *at* creation
/// so the secret is never briefly world-readable.
pub fn write_private(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(contents)
}

/// Replaces `path` on `commit`, so a write that stops halfway leaves the old
/// file as it was.
pub struct AtomicFile {
    pub file: BufWriter<File>,
    tmp: OsString,
    path: PathBuf,
}

impl AtomicFile {
    pub fn create(path: &Path) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        // Appended, not `with_extension`, so a non-JSON payload keeps its own
        // extension and two files in the same dir cannot collide on the temp name.
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        let (file, path) = (BufWriter::new(File::create(&tmp)?), path.to_owned());
        Ok(AtomicFile { file, tmp, path })
    }

    pub fn commit(self) -> std::io::Result<()> {
        self.file.into_inner()?.sync_all()?;
        std::fs::rename(&self.tmp, &self.path)
    }
}
