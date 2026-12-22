//! Pure-Rust Git loose/packfile object reader and RFC 1950/1951 DEFLATE inflate.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use super::git_ro::{GitDirs, oid_hex};

const MAX_OBJECT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PACK_BYTES: u64 = 256 * 1024 * 1024;
const MAX_DELTA_DEPTH: usize = 64;

pub(super) fn read_object(dirs: &GitDirs, oid: &[u8; 20]) -> Option<(String, Vec<u8>)> {
    let hex_id = oid_hex(oid);
    let loose = dirs
        .common_dir
        .join("objects")
        .join(&hex_id[..2])
        .join(&hex_id[2..]);
    if loose.is_file() {
        let raw = inflate_zlib(&read_bounded(
            &loose,
            MAX_OBJECT_BYTES as u64 + 1024 * 1024,
        )?)?;
        let nul = raw.iter().position(|&b| b == 0)?;
        let (kind, _) = std::str::from_utf8(&raw[..nul]).ok()?.split_once(' ')?;
        return Some((kind.to_owned(), raw[nul + 1..].to_vec()));
    }
    read_packed_object(dirs, oid, 0)
}

fn read_packed_object(dirs: &GitDirs, oid: &[u8; 20], depth: usize) -> Option<(String, Vec<u8>)> {
    if depth > MAX_DELTA_DEPTH {
        return None;
    }
    let pack_dir = dirs.common_dir.join("objects").join("pack");
    for entry in fs::read_dir(&pack_dir).ok()?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("idx")
            && let Some(offset) = find_offset_in_idx(&path, oid)
        {
            return read_pack_entry_at(dirs, &path.with_extension("pack"), offset, depth);
        }
    }
    None
}

fn find_offset_in_idx(idx_path: &Path, oid: &[u8; 20]) -> Option<u64> {
    let mut file = File::open(idx_path).ok()?;
    let len = file.metadata().ok()?.len();
    let header = read_at::<1032>(&mut file, 0)?;
    if &header[0..4] != b"\xfftOc" {
        return None;
    }
    if u32::from_be_bytes([header[4], header[5], header[6], header[7]]) != 2 {
        return None;
    }
    let fan = 8usize;
    let first = usize::from(oid[0]);
    let mut lo = if first == 0 {
        0
    } else {
        read_be_u32(&header, fan + (first - 1) * 4)? as u64
    };
    let mut hi = read_be_u32(&header, fan + first * 4)? as u64;
    let total = read_be_u32(&header, fan + 255 * 4)? as u64;
    let names = 1032u64;
    if lo > hi || hi > total || names + total * 28 > len {
        return None;
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = names + mid * 20;
        match read_at::<20>(&mut file, off)?.cmp(oid) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let offsets = names + total * 20 + total * 4;
                let off32 = u32::from_be_bytes(read_at::<4>(&mut file, offsets + mid * 4)?);
                if (off32 & 0x8000_0000) == 0 {
                    return Some(u64::from(off32));
                }
                let large_base = offsets + total * 4 + u64::from(off32 & 0x7FFF_FFFF) * 8;
                return Some(u64::from_be_bytes(read_at::<8>(&mut file, large_base)?));
            }
        }
    }
    None
}

fn read_at<const N: usize>(file: &mut File, offset: u64) -> Option<[u8; N]> {
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut bytes = [0u8; N];
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

pub(super) fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let before = file.metadata().ok()?;
    if before.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    (&mut file).take(limit + 1).read_to_end(&mut bytes).ok()?;
    let after = file.metadata().ok()?;
    if bytes.len() as u64 != before.len()
        || after.len() != before.len()
        || after.modified().ok()? != before.modified().ok()?
    {
        return None;
    }
    Some(bytes)
}

fn read_pack_entry_at(
    dirs: &GitDirs,
    pack_path: &Path,
    offset: u64,
    depth: usize,
) -> Option<(String, Vec<u8>)> {
    if depth > MAX_DELTA_DEPTH {
        return None;
    }
    let meta = fs::metadata(pack_path).ok()?;
    if meta.len() > MAX_PACK_BYTES || offset >= meta.len() {
        return None;
    }
    let mut file = File::open(pack_path).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let to_read = (meta.len() - offset).min(MAX_OBJECT_BYTES as u64 + 64) as usize;
    let mut buf = vec![0u8; to_read];
    let mut filled = 0usize;
    while filled < to_read {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return None,
        }
    }
    let slice = &buf[..filled];
    let first = *slice.first()?;
    let obj_type = (first >> 4) & 0x07;
    let mut pos = 1usize;
    let mut c = first;
    while (c & 0x80) != 0 {
        c = *slice.get(pos)?;
        pos += 1;
    }
    match obj_type {
        1..=4 => {
            let kind = match obj_type {
                1 => "commit",
                2 => "tree",
                3 => "blob",
                _ => "tag",
            };
            Some((kind.to_owned(), inflate_zlib(&slice[pos..])?))
        }
        6 => {
            let mut b = *slice.get(pos)?;
            pos += 1;
            let mut back = u64::from(b & 0x7F);
            while (b & 0x80) != 0 {
                b = *slice.get(pos)?;
                pos += 1;
                back = ((back + 1) << 7) | u64::from(b & 0x7F);
            }
            let delta = inflate_zlib(&slice[pos..])?;
            let (kind, base) =
                read_pack_entry_at(dirs, pack_path, offset.checked_sub(back)?, depth + 1)?;
            Some((kind, apply_git_delta(&base, &delta)?))
        }
        7 => {
            let mut ref_oid = [0u8; 20];
            ref_oid.copy_from_slice(slice.get(pos..pos + 20)?);
            let delta = inflate_zlib(&slice[pos + 20..])?;
            let (kind, base) = read_packed_object(dirs, &ref_oid, depth + 1)?;
            Some((kind, apply_git_delta(&base, &delta)?))
        }
        _ => None,
    }
}

fn apply_git_delta(base: &[u8], delta: &[u8]) -> Option<Vec<u8>> {
    let (src_len, mut pos) = read_varint(delta, 0)?;
    if src_len != base.len() {
        return None;
    }
    let (dst_len, next) = read_varint(delta, pos)?;
    pos = next;
    if dst_len > MAX_OBJECT_BYTES {
        return None;
    }
    let mut out = Vec::with_capacity(dst_len);
    while pos < delta.len() {
        let op = delta[pos];
        pos += 1;
        if (op & 0x80) != 0 {
            let (mut off, mut len) = (0usize, 0usize);
            for s in 0..4 {
                if (op & (1 << s)) != 0 {
                    off |= usize::from(*delta.get(pos)?) << (s * 8);
                    pos += 1;
                }
            }
            for s in 0..3 {
                if (op & (1 << (4 + s))) != 0 {
                    len |= usize::from(*delta.get(pos)?) << (s * 8);
                    pos += 1;
                }
            }
            if len == 0 {
                len = 0x1_0000;
            }
            out.extend_from_slice(base.get(off..off.checked_add(len)?)?);
        } else if op > 0 {
            let len = usize::from(op);
            out.extend_from_slice(delta.get(pos..pos.checked_add(len)?)?);
            pos += len;
        } else {
            return None;
        }
    }
    Some(out)
}

fn read_varint(data: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    let (mut val, mut shift) = (0usize, 0usize);
    loop {
        let b = *data.get(pos)?;
        pos += 1;
        val |= usize::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
}

fn read_be_u32(data: &[u8], pos: usize) -> Option<u32> {
    let s = data.get(pos..pos + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn inflate_zlib(input: &[u8]) -> Option<Vec<u8>> {
    if input.len() < 2 {
        return None;
    }
    let (cmf, flg) = (input[0], input[1]);
    if (cmf & 0x0F) != 8 || ((u16::from(cmf) * 256 + u16::from(flg)) % 31) != 0 {
        return None;
    }
    let start = if (flg & 0x20) != 0 { 6 } else { 2 };
    let mut bits = BitReader::new(input.get(start..)?);
    let mut out = Vec::new();
    loop {
        let bfinal = bits.read_bits(1)?;
        match bits.read_bits(2)? {
            0 => {
                bits.align_byte();
                let len = bits.read_u16_le()?;
                if len != !bits.read_u16_le()? {
                    return None;
                }
                let raw = bits.read_bytes(usize::from(len))?;
                if out.len() + raw.len() > MAX_OBJECT_BYTES {
                    return None;
                }
                out.extend_from_slice(raw);
            }
            1 => {
                let (lit, dist) = fixed_tables()?;
                inflate_block(&mut bits, &lit, &dist, &mut out)?;
            }
            2 => {
                let (lit, dist) = read_dynamic_tables(&mut bits)?;
                inflate_block(&mut bits, &lit, &dist, &mut out)?;
            }
            _ => return None,
        }
        if bfinal == 1 {
            return Some(out);
        }
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u32,
    bit_count: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_buf: 0,
            bit_count: 0,
        }
    }
    fn read_bits(&mut self, n: u8) -> Option<u32> {
        while self.bit_count < n {
            let b = *self.data.get(self.byte_pos)?;
            self.byte_pos += 1;
            self.bit_buf |= u32::from(b) << self.bit_count;
            self.bit_count += 8;
        }
        let val = self.bit_buf & ((1u32 << n) - 1);
        self.bit_buf >>= n;
        self.bit_count -= n;
        Some(val)
    }
    fn align_byte(&mut self) {
        let drop = self.bit_count % 8;
        self.bit_buf >>= drop;
        self.bit_count -= drop;
    }
    fn read_u16_le(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes([
            self.read_bits(8)? as u8,
            self.read_bits(8)? as u8,
        ]))
    }
    fn read_bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        self.byte_pos = self.byte_pos.checked_sub((self.bit_count / 8) as usize)?;
        self.bit_buf = 0;
        self.bit_count = 0;
        let end = self.byte_pos.checked_add(n)?;
        let s = self.data.get(self.byte_pos..end)?;
        self.byte_pos = end;
        Some(s)
    }
}

struct HuffTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            if len > 15 {
                return None;
            }
            if len > 0 {
                counts[usize::from(len)] += 1;
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + counts[len];
        }
        let mut symbols = vec![0u16; counts.iter().map(|&c| usize::from(c)).sum()];
        for (sym, &len) in lengths.iter().enumerate() {
            if len > 0 {
                let idx = usize::from(offs[usize::from(len)]);
                offs[usize::from(len)] += 1;
                if let Some(slot) = symbols.get_mut(idx) {
                    *slot = sym as u16;
                }
            }
        }
        Some(Self { counts, symbols })
    }
    fn decode(&self, bits: &mut BitReader<'_>) -> Option<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=15 {
            code |= bits.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                return self.symbols.get((index + (code - first)) as usize).copied();
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        None
    }
}

fn fixed_tables() -> Option<(HuffTable, HuffTable)> {
    let mut lit = [0u8; 288];
    lit[..144].fill(8);
    lit[144..256].fill(9);
    lit[256..280].fill(7);
    lit[280..288].fill(8);
    Some((
        HuffTable::from_lengths(&lit)?,
        HuffTable::from_lengths(&[5u8; 32])?,
    ))
}

fn read_dynamic_tables(bits: &mut BitReader<'_>) -> Option<(HuffTable, HuffTable)> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let hlit = bits.read_bits(5)? as usize + 257;
    let hdist = bits.read_bits(5)? as usize + 1;
    let hclen = bits.read_bits(4)? as usize + 4;
    let mut cl = [0u8; 19];
    for i in 0..hclen {
        cl[ORDER[i]] = bits.read_bits(3)? as u8;
    }
    let cl_tab = HuffTable::from_lengths(&cl)?;
    let total = hlit + hdist;
    let mut lens = Vec::with_capacity(total);
    while lens.len() < total {
        match cl_tab.decode(bits)? {
            s @ 0..=15 => lens.push(s as u8),
            16 => {
                let prev = *lens.last()?;
                let rep = bits.read_bits(2)? as usize + 3;
                lens.resize((lens.len() + rep).min(total), prev);
            }
            17 => lens.resize((lens.len() + bits.read_bits(3)? as usize + 3).min(total), 0),
            18 => lens.resize(
                (lens.len() + bits.read_bits(7)? as usize + 11).min(total),
                0,
            ),
            _ => return None,
        }
    }
    Some((
        HuffTable::from_lengths(&lens[..hlit])?,
        HuffTable::from_lengths(&lens[hlit..])?,
    ))
}

fn inflate_block(
    bits: &mut BitReader<'_>,
    lit_tab: &HuffTable,
    dist_tab: &HuffTable,
    out: &mut Vec<u8>,
) -> Option<()> {
    const LBASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEXT: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DBASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DEXT: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];
    loop {
        let sym = lit_tab.decode(bits)?;
        if sym < 256 {
            if out.len() >= MAX_OBJECT_BYTES {
                return None;
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Some(());
        } else {
            let lidx = usize::from(sym - 257);
            let len = usize::from(*LBASE.get(lidx)?) + bits.read_bits(*LEXT.get(lidx)?)? as usize;
            let dsym = usize::from(dist_tab.decode(bits)?);
            let dist = usize::from(*DBASE.get(dsym)?) + bits.read_bits(*DEXT.get(dsym)?)? as usize;
            if dist == 0 || dist > out.len() || out.len() + len > MAX_OBJECT_BYTES {
                return None;
            }
            for _ in 0..len {
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/pack_inflate.rs"]
mod coverage_pack_inflate;
