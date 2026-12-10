//! Statuses and per-call freshness. A file is compared with the base's record by size and
//! modification time first, and hashed only where those differ.

use crate::base::adapter::{hex, Project};
use crate::fail::{io, Res};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::Path;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Exact,
    Candidate,
    NotInIndex,
    /// The question is not one the index's schema can answer (#1184).
    NotInCorpus,
    Stale,
    Ambiguous,
    Partial,
    Underpowered,
}

impl Status {
    pub fn word(self) -> &'static str {
        match self {
            Status::Exact => "exact",
            Status::Candidate => "candidate",
            Status::NotInIndex => "not_in_index",
            Status::NotInCorpus => "not_in_corpus",
            Status::Stale => "stale",
            Status::Ambiguous => "ambiguous",
            Status::Partial => "partial",
            Status::Underpowered => "underpowered",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileState {
    Clean,
    /// The working tree differs from the indexed bytes, or the file is gone.
    Stale,
    NotInIndex,
}

pub fn mtime_ns(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(-1)
}

/// SHA-256 of a file, streamed in 64 KiB chunks.
pub fn hash_file(path: &Path) -> Res<String> {
    let mut f = std::fs::File::open(path).map_err(|e| io("file_unreadable", "open a file to hash", e, "check the file"))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = f.read(&mut buf).map_err(|e| io("file_unreadable", "read a file to hash", e, "check the file"))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex(&h.finalize()))
}

/// Freshness of one indexed file. Cost: one row read and one `stat`; a hash only on mismatch.
pub fn file_state(p: &Project, rel: &str) -> Res<FileState> {
    let Some(row) = p.file(rel)? else { return Ok(FileState::NotInIndex) };
    let path = p.root.join(rel);
    let Ok(meta) = std::fs::metadata(&path) else { return Ok(FileState::Stale) };
    if meta.len() as i64 == row.size && mtime_ns(&meta) == row.mtime_ns {
        return Ok(FileState::Clean);
    }
    Ok(if hash_file(&path)? == row.sha256 { FileState::Clean } else { FileState::Stale })
}
