//! A reader for SCIP indexes (`scip.proto`), written for the few fields Astrolabe needs, with no
//! dependency: each document's path, and each occurrence's start line, symbol and roles.
//! Documents are read one at a time from the file, so memory holds one document, not the index.
//!
//! Wire format: a key is a varint (field number << 3 | wire type); wire types 0 varint, 1 fixed
//! 64, 2 length-delimited, 5 fixed 32. `Index.documents` = 2; `Document.relative_path` = 1,
//! `occurrences` = 2; `Occurrence.range` = 1 (packed int32, the older form), `symbol` = 2,
//! `symbol_roles` = 3, `single_line_range` = 8 and `multi_line_range` = 9 (the newer form; field
//! 1 of either is the start line).

use crate::fail::{io, Fail, Res};
use std::io::{BufReader, Read};

/// One occurrence: 0-based start line, symbol, whether it defines the symbol.
pub struct Occ {
    pub line: u32,
    pub symbol: String,
    pub def: bool,
}

pub struct Doc {
    pub path: String,
    pub occs: Vec<Occ>,
}

fn bad(what: &str) -> Fail {
    Fail::new("precise_unreadable", format!("the SCIP index is malformed: {what}"), "re-run the indexer")
}

fn varint_from(r: &mut impl Read) -> Res<Option<u64>> {
    let (mut v, mut shift) = (0u64, 0u32);
    let mut b = [0u8; 1];
    loop {
        match r.read(&mut b) {
            Ok(0) if shift == 0 => return Ok(None),
            Ok(0) => return Err(bad("truncated varint")),
            Ok(_) => {}
            Err(e) => return Err(io("precise_unreadable", "read the SCIP index", e, "re-run the indexer")),
        }
        v |= ((b[0] & 0x7f) as u64) << shift;
        if b[0] & 0x80 == 0 {
            return Ok(Some(v));
        }
        shift += 7;
        if shift > 63 {
            return Err(bad("varint too long"));
        }
    }
}

/// A cursor over one message's bytes.
struct Buf<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Buf<'a> {
    fn varint(&mut self) -> Res<u64> {
        let (mut v, mut shift) = (0u64, 0u32);
        loop {
            let byte = *self.b.get(self.at).ok_or_else(|| bad("truncated varint"))?;
            self.at += 1;
            v |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(v);
            }
            shift += 7;
            if shift > 63 {
                return Err(bad("varint too long"));
            }
        }
    }
    fn bytes(&mut self) -> Res<&'a [u8]> {
        let n = self.varint()? as usize;
        let s = self.b.get(self.at..self.at + n).ok_or_else(|| bad("field runs past its message"))?;
        self.at += n;
        Ok(s)
    }
    fn skip(&mut self, wire: u64) -> Res<()> {
        match wire {
            0 => {
                self.varint()?;
            }
            1 => self.at += 8,
            2 => {
                self.bytes()?;
            }
            5 => self.at += 4,
            _ => return Err(bad("unknown wire type")),
        }
        Ok(())
    }
    fn done(&self) -> bool {
        self.at >= self.b.len()
    }
}

/// The first varint of a message, field 1 (a range's start line).
fn first_field(b: &[u8]) -> Res<u32> {
    let mut m = Buf { b, at: 0 };
    while !m.done() {
        let key = m.varint()?;
        if key >> 3 == 1 && key & 7 == 0 {
            return Ok(m.varint()? as u32);
        }
        m.skip(key & 7)?;
    }
    Ok(0)
}

fn occurrence(b: &[u8]) -> Res<Occ> {
    let mut m = Buf { b, at: 0 };
    let mut o = Occ { line: 0, symbol: String::new(), def: false };
    while !m.done() {
        let key = m.varint()?;
        match (key >> 3, key & 7) {
            (1, 2) => {
                let packed = m.bytes()?;
                o.line = Buf { b: packed, at: 0 }.varint()? as u32;
            }
            (1, 0) => o.line = m.varint()? as u32,
            (2, 2) => o.symbol = String::from_utf8_lossy(m.bytes()?).into_owned(),
            (3, 0) => o.def = m.varint()? & 1 == 1,
            (8 | 9, 2) => o.line = first_field(m.bytes()?)?,
            (_, w) => m.skip(w)?,
        }
    }
    Ok(o)
}

fn document(b: &[u8]) -> Res<Doc> {
    let mut m = Buf { b, at: 0 };
    let mut d = Doc { path: String::new(), occs: Vec::new() };
    while !m.done() {
        let key = m.varint()?;
        match (key >> 3, key & 7) {
            (1, 2) => d.path = String::from_utf8_lossy(m.bytes()?).replace('\\', "/"),
            (2, 2) => {
                let o = occurrence(m.bytes()?)?;
                if !o.symbol.is_empty() && !o.symbol.starts_with("local ") {
                    d.occs.push(o);
                }
            }
            (_, w) => m.skip(w)?,
        }
    }
    Ok(d)
}

/// Calls `each` with every document of the index at `path`, in file order.
pub fn each_document(path: &std::path::Path, mut each: impl FnMut(Doc) -> Res<()>) -> Res<()> {
    let f = std::fs::File::open(path).map_err(|e| io("precise_unreadable", "open the SCIP index", e, "re-run the indexer"))?;
    let mut r = BufReader::with_capacity(1 << 16, f);
    let mut buf = Vec::new();
    while let Some(key) = varint_from(&mut r)? {
        let wire = key & 7;
        let len = match wire {
            0 => {
                varint_from(&mut r)?;
                continue;
            }
            1 => 8,
            5 => 4,
            2 => varint_from(&mut r)?.ok_or_else(|| bad("truncated length"))? as usize,
            _ => return Err(bad("unknown wire type")),
        };
        buf.resize(len, 0);
        r.read_exact(&mut buf).map_err(|e| io("precise_unreadable", "read the SCIP index", e, "re-run the indexer"))?;
        if key >> 3 == 2 && wire == 2 {
            each(document(&buf)?)?;
        }
    }
    Ok(())
}
