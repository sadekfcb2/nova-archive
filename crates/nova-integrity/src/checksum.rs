use crc::{CRC_16_ARC, CRC_64_ECMA_182, CRC_64_XZ, Crc};
use serde::{Deserialize, Serialize};
use sha2::Digest;
use std::fmt;
use std::io::{self, Read, Write};

const CRC64_XZ_ALG: Crc<u64> = Crc::<u64>::new(&CRC_64_XZ);
const CRC64_ECMA_ALG: Crc<u64> = Crc::<u64>::new(&CRC_64_ECMA_182);
const CRC16_ARC_ALG: Crc<u16> = Crc::<u16>::new(&CRC_16_ARC);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ChecksumAlgorithm {
    Crc32,
    Crc32c,
    Crc64Xz,
    Crc64Ecma,
    Crc16Arc,
    CpioSum32,
    Sha256,
    Blake3,
}

impl ChecksumAlgorithm {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Crc32 => "CRC32",
            Self::Crc32c => "CRC32C",
            Self::Crc64Xz => "CRC64-XZ",
            Self::Crc64Ecma => "CRC64-ECMA",
            Self::Crc16Arc => "CRC16-ARC",
            Self::CpioSum32 => "CPIO-SUM32",
            Self::Sha256 => "SHA-256",
            Self::Blake3 => "BLAKE3",
        }
    }
}

impl fmt::Display for ChecksumAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChecksumValue {
    pub algorithm: ChecksumAlgorithm,
    pub hex: String,
}

impl ChecksumValue {
    pub fn crc32(value: u32) -> Self {
        Self {
            algorithm: ChecksumAlgorithm::Crc32,
            hex: format!("{value:08x}"),
        }
    }

    pub fn crc32c(value: u32) -> Self {
        Self {
            algorithm: ChecksumAlgorithm::Crc32c,
            hex: format!("{value:08x}"),
        }
    }

    pub fn crc64_xz(value: u64) -> Self {
        Self {
            algorithm: ChecksumAlgorithm::Crc64Xz,
            hex: format!("{value:016x}"),
        }
    }

    pub fn crc64_ecma(value: u64) -> Self {
        Self {
            algorithm: ChecksumAlgorithm::Crc64Ecma,
            hex: format!("{value:016x}"),
        }
    }

    pub fn crc16_arc(value: u16) -> Self {
        Self {
            algorithm: ChecksumAlgorithm::Crc16Arc,
            hex: format!("{value:04x}"),
        }
    }

    pub fn cpio_sum32(value: u32) -> Self {
        Self {
            algorithm: ChecksumAlgorithm::CpioSum32,
            hex: format!("{value:08x}"),
        }
    }

    pub fn from_bytes(algorithm: ChecksumAlgorithm, bytes: &[u8]) -> Self {
        let mut hex = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            use std::fmt::Write as _;
            let _ = write!(&mut hex, "{b:02x}");
        }
        Self { algorithm, hex }
    }

    pub fn matches(&self, other: &Self) -> bool {
        self.algorithm == other.algorithm && self.hex.eq_ignore_ascii_case(&other.hex)
    }

    pub fn matches_hex(&self, expected_hex: &str) -> bool {
        self.hex.eq_ignore_ascii_case(expected_hex.trim())
    }
}

/// Incremental streaming checksum calculator with constant memory footprint.
pub enum ChecksumHasher {
    Crc32(crc32fast::Hasher),
    Crc32c(u32),
    Crc64Xz(crc::Digest<'static, u64>),
    Crc64Ecma(crc::Digest<'static, u64>),
    Crc16Arc(crc::Digest<'static, u16>),
    CpioSum32(u32),
    Sha256(Box<sha2::Sha256>),
    Blake3(Box<blake3::Hasher>),
}

impl ChecksumHasher {
    pub fn new(algorithm: ChecksumAlgorithm) -> Self {
        match algorithm {
            ChecksumAlgorithm::Crc32 => Self::Crc32(crc32fast::Hasher::new()),
            ChecksumAlgorithm::Crc32c => Self::Crc32c(0),
            ChecksumAlgorithm::Crc64Xz => Self::Crc64Xz(CRC64_XZ_ALG.digest()),
            ChecksumAlgorithm::Crc64Ecma => Self::Crc64Ecma(CRC64_ECMA_ALG.digest()),
            ChecksumAlgorithm::Crc16Arc => Self::Crc16Arc(CRC16_ARC_ALG.digest()),
            ChecksumAlgorithm::CpioSum32 => Self::CpioSum32(0),
            ChecksumAlgorithm::Sha256 => Self::Sha256(Box::new(sha2::Sha256::new())),
            ChecksumAlgorithm::Blake3 => Self::Blake3(Box::new(blake3::Hasher::new())),
        }
    }

    pub fn algorithm(&self) -> ChecksumAlgorithm {
        match self {
            Self::Crc32(_) => ChecksumAlgorithm::Crc32,
            Self::Crc32c(_) => ChecksumAlgorithm::Crc32c,
            Self::Crc64Xz(_) => ChecksumAlgorithm::Crc64Xz,
            Self::Crc64Ecma(_) => ChecksumAlgorithm::Crc64Ecma,
            Self::Crc16Arc(_) => ChecksumAlgorithm::Crc16Arc,
            Self::CpioSum32(_) => ChecksumAlgorithm::CpioSum32,
            Self::Sha256(_) => ChecksumAlgorithm::Sha256,
            Self::Blake3(_) => ChecksumAlgorithm::Blake3,
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Crc32(h) => h.update(data),
            Self::Crc32c(state) => *state = crc32c::crc32c_append(*state, data),
            Self::Crc64Xz(d) => d.update(data),
            Self::Crc64Ecma(d) => d.update(data),
            Self::Crc16Arc(d) => d.update(data),
            Self::CpioSum32(sum) => {
                for &b in data {
                    *sum = sum.wrapping_add(u32::from(b));
                }
            }
            Self::Sha256(h) => h.update(data),
            Self::Blake3(h) => {
                h.update(data);
            }
        }
    }

    pub fn finalize(self) -> ChecksumValue {
        match self {
            Self::Crc32(h) => ChecksumValue::crc32(h.finalize()),
            Self::Crc32c(v) => ChecksumValue::crc32c(v),
            Self::Crc64Xz(d) => ChecksumValue::crc64_xz(d.finalize()),
            Self::Crc64Ecma(d) => ChecksumValue::crc64_ecma(d.finalize()),
            Self::Crc16Arc(d) => ChecksumValue::crc16_arc(d.finalize()),
            Self::CpioSum32(v) => ChecksumValue::cpio_sum32(v),
            Self::Sha256(h) => {
                let bytes = h.finalize();
                ChecksumValue::from_bytes(ChecksumAlgorithm::Sha256, &bytes)
            }
            Self::Blake3(h) => {
                let hash = h.finalize();
                ChecksumValue::from_bytes(ChecksumAlgorithm::Blake3, hash.as_bytes())
            }
        }
    }
}

/// Convenience one-shot helper for slices (used in unit tests and small headers).
pub fn compute_checksum_bytes(algorithm: ChecksumAlgorithm, data: &[u8]) -> ChecksumValue {
    let mut hasher = ChecksumHasher::new(algorithm);
    hasher.update(data);
    hasher.finalize()
}

/// Zero-extra-copy streaming writer that updates a `ChecksumHasher` inline while writing to disk.
pub struct HashingWriter<W: Write> {
    inner: W,
    hasher: ChecksumHasher,
    bytes_written: u64,
}

impl<W: Write> HashingWriter<W> {
    pub fn new(inner: W, algorithm: ChecksumAlgorithm) -> Self {
        Self {
            inner,
            hasher: ChecksumHasher::new(algorithm),
            bytes_written: 0,
        }
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub fn finish(mut self) -> io::Result<(W, ChecksumValue, u64)> {
        self.inner.flush()?;
        Ok((self.inner, self.hasher.finalize(), self.bytes_written))
    }
}

impl<W: Write> Write for HashingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(buf)?;
        self.hasher.update(&buf[..written]);
        self.bytes_written += written as u64;
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Zero-extra-copy streaming reader that updates a `ChecksumHasher` while reading.
pub struct HashingReader<R: Read> {
    inner: R,
    hasher: ChecksumHasher,
    bytes_read: u64,
}

impl<R: Read> HashingReader<R> {
    pub fn new(inner: R, algorithm: ChecksumAlgorithm) -> Self {
        Self {
            inner,
            hasher: ChecksumHasher::new(algorithm),
            bytes_read: 0,
        }
    }

    pub fn finish(self) -> (R, ChecksumValue, u64) {
        (self.inner, self.hasher.finalize(), self.bytes_read)
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
            self.bytes_read += n as u64;
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_standard_crc32_vector() {
        let val = compute_checksum_bytes(ChecksumAlgorithm::Crc32, b"123456789");
        assert_eq!(val.hex, "cbf43926");
    }

    #[test]
    fn verifies_standard_crc32c_vector() {
        let val = compute_checksum_bytes(ChecksumAlgorithm::Crc32c, b"123456789");
        assert_eq!(val.hex, "e3069283");
    }

    #[test]
    fn verifies_standard_crc64_xz_vector() {
        let val = compute_checksum_bytes(ChecksumAlgorithm::Crc64Xz, b"123456789");
        assert_eq!(val.hex, "995dc9bbdf1939fa");
    }

    #[test]
    fn verifies_standard_crc16_arc_vector() {
        let val = compute_checksum_bytes(ChecksumAlgorithm::Crc16Arc, b"123456789");
        assert_eq!(val.hex, "bb3d");
    }

    #[test]
    fn verifies_sha256_and_blake3() {
        let sha = compute_checksum_bytes(ChecksumAlgorithm::Sha256, b"abc");
        assert_eq!(
            sha.hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let b3 = compute_checksum_bytes(ChecksumAlgorithm::Blake3, b"abc");
        assert_eq!(b3.hex.len(), 64);
    }

    #[test]
    fn hashing_writer_matches_direct_checksum() {
        let mut sink = Vec::new();
        let mut hw = HashingWriter::new(&mut sink, ChecksumAlgorithm::Crc32);
        hw.write_all(b"12345").unwrap();
        hw.write_all(b"6789").unwrap();
        let (_, checksum, written) = hw.finish().unwrap();
        assert_eq!(written, 9);
        assert_eq!(checksum.hex, "cbf43926");
    }
}
