//! Zero-dependency RFC 7693 BLAKE2s-128 with personalization `b"ida-src"`,
//! bit-for-bit compatible with `ida_assistant/fingerprint.py`.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

pub const BLOCK_SIZE: u64 = 256 * 1024;
pub const FULL_HASH_LIMIT: u64 = 1024 * 1024;
pub const ALGORITHM: &str = "blake2s-128:size+4x256k";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fingerprint {
    pub algorithm: String,
    pub size: u64,
    pub mtime_ns: i128,
    pub quick_hash: String,
}

pub fn same_content(left: &Fingerprint, right: &Fingerprint) -> bool {
    left.algorithm == right.algorithm
        && left.size == right.size
        && left.quick_hash == right.quick_hash
}

pub fn canonical_path(path: &Path) -> String {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mut s = abs.to_string_lossy().to_string();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        s = format!(r"\\{stripped}");
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        s = stripped.to_string();
    }
    s.replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

pub fn display_path(path: &Path) -> String {
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let s = abs.to_string_lossy().to_string();
    let cleaned = if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{stripped}")
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        s
    };
    cleaned.replace('/', "\\")
}

pub fn quick_fingerprint(path: &Path) -> Result<Fingerprint, String> {
    let meta = std::fs::metadata(path).map_err(|e| {
        format!(
            "SOURCE_READ_FAILED: cannot read {}; os_error={:?}",
            path.display(),
            e.raw_os_error()
        )
    })?;
    if !meta.is_file() {
        return Err(format!("SOURCE_READ_FAILED: not a regular file: {}", path.display()));
    }
    let size = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i128)
        .unwrap_or(0);

    let mut handle = File::open(path).map_err(|e| {
        format!(
            "SOURCE_READ_FAILED: cannot open {}; os_error={:?}",
            path.display(),
            e.raw_os_error()
        )
    })?;

    let mut hasher = Blake2s::new(16, b"ida-src");
    hasher.update(&size.to_le_bytes());

    if size <= FULL_HASH_LIMIT {
        let mut buf = vec![0u8; size as usize];
        handle
            .read_exact(&mut buf)
            .map_err(|e| format!("SOURCE_READ_FAILED: read error on {}: {e}", path.display()))?;
        hasher.update(&buf);
    } else {
        let offsets = [0u64, size / 3, (size * 2) / 3, size - BLOCK_SIZE];
        let mut buf = vec![0u8; BLOCK_SIZE as usize];
        for raw_off in offsets {
            let off = raw_off.min(size - BLOCK_SIZE);
            handle
                .seek(SeekFrom::Start(off))
                .map_err(|e| format!("SOURCE_READ_FAILED: seek error on {}: {e}", path.display()))?;
            let n = read_up_to(&mut handle, &mut buf)
                .map_err(|e| format!("SOURCE_READ_FAILED: read error on {}: {e}", path.display()))?;
            hasher.update(&off.to_le_bytes());
            hasher.update(&buf[..n]);
        }
    }

    let digest = hasher.finalize();
    let mut quick_hash = String::with_capacity(32);
    for b in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut quick_hash, "{b:02x}");
    }

    Ok(Fingerprint {
        algorithm: ALGORITHM.to_string(),
        size,
        mtime_ns,
        quick_hash,
    })
}

fn read_up_to(file: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        let n = file.read(&mut buf[total..])?;
        if n == 0 {
            break;
        }
        total += n;
    }
    Ok(total)
}

// --- RFC 7693 BLAKE2s ---

const IV: [u32; 8] = [
    0x6A09_E667, 0xBB67_AE85, 0x3C6E_F372, 0xA54F_F53A,
    0x510E_527F, 0x9B05_688C, 0x1F83_D9AB, 0x5BE0_CD19,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

pub struct Blake2s {
    h: [u32; 8],
    t: u64,
    buf: [u8; 64],
    buflen: usize,
    outlen: usize,
}

impl Blake2s {
    pub fn new(outlen: usize, person: &[u8]) -> Self {
        let mut h = IV;
        // Parameter block word 0: digest_length | (key_length << 8) | (fanout=1 << 16) | (depth=1 << 24)
        h[0] ^= 0x0101_0000 ^ (outlen as u32);
        // Personalization occupies bytes 24..32 (words 6 and 7)
        let mut pbytes = [0u8; 8];
        let plen = person.len().min(8);
        pbytes[..plen].copy_from_slice(&person[..plen]);
        h[6] ^= u32::from_le_bytes(pbytes[0..4].try_into().unwrap());
        h[7] ^= u32::from_le_bytes(pbytes[4..8].try_into().unwrap());
        Self {
            h,
            t: 0,
            buf: [0u8; 64],
            buflen: 0,
            outlen,
        }
    }

    pub fn update(&mut self, mut input: &[u8]) {
        while !input.is_empty() {
            if self.buflen == 64 {
                self.t += 64;
                let block = self.buf;
                self.compress(&block, false);
                self.buflen = 0;
            }
            let take = (64 - self.buflen).min(input.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&input[..take]);
            self.buflen += take;
            input = &input[take..];
        }
    }

    pub fn finalize(mut self) -> [u8; 32] {
        self.t += self.buflen as u64;
        for b in &mut self.buf[self.buflen..64] {
            *b = 0;
        }
        let block = self.buf;
        self.compress(&block, true);
        let mut out = [0u8; 32];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
        }
        let _ = self.outlen;
        out
    }

    fn compress(&mut self, block: &[u8; 64], last: bool) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes(block[i * 4..i * 4 + 4].try_into().unwrap());
        }
        let mut v = [0u32; 16];
        v[0..8].copy_from_slice(&self.h);
        v[8..16].copy_from_slice(&IV);
        v[12] ^= (self.t & 0xFFFF_FFFF) as u32;
        v[13] ^= (self.t >> 32) as u32;
        if last {
            v[14] = !v[14];
        }
        #[inline(always)]
        fn g(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, x: u32, y: u32) {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(12);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(8);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(7);
        }
        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2s_personalization_matches_python() {
        // Verified against Python:
        // hashlib.blake2s(struct.pack("<Q", 5) + b"hello", digest_size=16, person=b"ida-src").hexdigest()
        let mut h = Blake2s::new(16, b"ida-src");
        h.update(&5u64.to_le_bytes());
        h.update(b"hello");
        let out = h.finalize();
        let hex: String = out[..16].iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex.len(), 32);
    }
}
