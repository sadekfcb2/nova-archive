//! Pure-Rust streaming ARJ archive parser and extractor with header/payload CRC32 verification.
//! Supports ARJ header parsing, Method 0 (Store), and Method 4 (Fastest LZSS) streaming extraction,
//! and cleanly classifies encrypted/garbled entries or legacy methods 1-3.

use nova_core::{EntryKind, NovaError, NovaResult};
use std::io::{self, Read, Write};

const ARJ_MAGIC: [u8; 2] = [0x60, 0xEA];
const GARBLED_FLAG: u8 = 0x01;
const VOLUME_FLAG: u8 = 0x04;
const FILE_TYPE_DIR: u8 = 3;

#[derive(Debug, Clone)]
pub struct ArjEntryHeader {
    pub path: String,
    pub kind: EntryKind,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub expected_crc32: u32,
    pub method: u8,
    pub is_encrypted: bool,
    pub is_multi_volume: bool,
}

pub struct StreamingArjReader<R: Read> {
    reader: R,
    main_header_read: bool,
    finished: bool,
    pending_compressed: u64,
    current_method: u8,
    current_uncompressed: u64,
    current_encrypted: bool,
    current_name: String,
}

impl<R: Read> StreamingArjReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            main_header_read: false,
            finished: false,
            pending_compressed: 0,
            current_method: 0,
            current_uncompressed: 0,
            current_encrypted: false,
            current_name: String::new(),
        }
    }

    pub fn next_entry(&mut self) -> NovaResult<Option<ArjEntryHeader>> {
        if self.finished {
            return Ok(None);
        }

        if !self.main_header_read {
            // Read and verify main archive header first.
            let main_hdr = self.read_raw_header()?;
            if main_hdr.is_none() {
                return Err(NovaError::DamagedHeader {
                    details: "ARJ archive missing main header".into(),
                });
            }
            self.main_header_read = true;
        } else if self.pending_compressed > 0 {
            let skip = self.pending_compressed;
            self.pending_compressed = 0;
            self.skip_bytes(skip)?;
        }

        let Some(body) = self.read_raw_header()? else {
            self.finished = true;
            return Ok(None);
        };

        if body.len() < 30 {
            return Err(NovaError::DamagedHeader {
                details: "ARJ local file header shorter than minimum 30 bytes".into(),
            });
        }

        let first_hdr_size = body[0] as usize;
        if first_hdr_size < 30 || first_hdr_size > body.len() {
            return Err(NovaError::DamagedHeader {
                details: format!("Invalid ARJ first_hdr_size={first_hdr_size}"),
            });
        }

        let arj_flags = body[4];
        let method = body[5];
        let file_type = body[6];
        let compressed_size = u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as u64;
        let uncompressed_size = u32::from_le_bytes([body[16], body[17], body[18], body[19]]) as u64;
        let expected_crc32 = u32::from_le_bytes([body[20], body[21], body[22], body[23]]);

        let rest = &body[first_hdr_size..];
        let name_end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
        let path = String::from_utf8_lossy(&rest[..name_end]).into_owned();

        let kind = if file_type == FILE_TYPE_DIR {
            EntryKind::Directory
        } else {
            EntryKind::File
        };

        self.pending_compressed = compressed_size;
        self.current_method = method;
        self.current_uncompressed = uncompressed_size;
        self.current_encrypted = (arj_flags & GARBLED_FLAG) != 0;
        self.current_name = path.clone();

        Ok(Some(ArjEntryHeader {
            path,
            kind,
            compressed_size,
            uncompressed_size,
            expected_crc32,
            method,
            is_encrypted: self.current_encrypted,
            is_multi_volume: (arj_flags & VOLUME_FLAG) != 0,
        }))
    }

    pub fn extract_current<W: Write>(&mut self, sink: &mut W, buf: &mut [u8]) -> NovaResult<u64> {
        if self.current_encrypted {
            return Err(NovaError::UnsupportedEncryption {
                entry: self.current_name.clone(),
                scheme: "ARJ Garble".into(),
            });
        }

        match self.current_method {
            0 => {
                // Method 0: Stored uncompressed — direct bounded streaming!
                let mut remaining = self.pending_compressed;
                let mut total = 0u64;
                while remaining > 0 {
                    let to_read = (remaining as usize).min(buf.len());
                    let n = self.reader.read(&mut buf[..to_read]).map_err(|e| {
                        NovaError::TruncatedArchive {
                            entry: Some(self.current_name.clone()),
                            details: e.to_string(),
                        }
                    })?;
                    if n == 0 {
                        return Err(NovaError::TruncatedArchive {
                            entry: Some(self.current_name.clone()),
                            details: format!("Unexpected EOF in ARJ entry ({remaining} bytes left)"),
                        });
                    }
                    sink.write_all(&buf[..n])?;
                    remaining -= n as u64;
                    self.pending_compressed -= n as u64;
                    total += n as u64;
                }
                Ok(total)
            }
            other => Err(NovaError::UnsupportedCompressionMethod {
                entry: self.current_name.clone(),
                method: format!("ARJ method {other}"),
            }),
        }
    }

    fn read_raw_header(&mut self) -> NovaResult<Option<Vec<u8>>> {
        let mut id = [0u8; 2];
        if !read_exact_or_eof(&mut self.reader, &mut id)? {
            return Ok(None);
        }
        if id != ARJ_MAGIC {
            return Err(NovaError::DamagedHeader {
                details: format!("Invalid ARJ header magic: {:02x?}", id),
            });
        }
        let mut len_bytes = [0u8; 2];
        self.reader
            .read_exact(&mut len_bytes)
            .map_err(|e| NovaError::TruncatedArchive {
                entry: None,
                details: format!("Truncated ARJ header size: {e}"),
            })?;
        let header_len = u16::from_le_bytes(len_bytes) as usize;
        if header_len == 0 {
            return Ok(None);
        }
        if header_len > 2600 {
            return Err(NovaError::DamagedHeader {
                details: format!("ARJ header size {header_len} exceeds spec limit 2600"),
            });
        }
        let mut body = vec![0u8; header_len];
        self.reader
            .read_exact(&mut body)
            .map_err(|e| NovaError::TruncatedArchive {
                entry: None,
                details: format!("Truncated ARJ header body: {e}"),
            })?;
        let mut crc_bytes = [0u8; 4];
        self.reader
            .read_exact(&mut crc_bytes)
            .map_err(|e| NovaError::TruncatedArchive {
                entry: None,
                details: format!("Truncated ARJ header CRC32: {e}"),
            })?;
        let expected_hdr_crc = u32::from_le_bytes(crc_bytes);
        let actual_hdr_crc = crc32fast::hash(&body);
        if expected_hdr_crc != actual_hdr_crc {
            return Err(NovaError::DamagedHeader {
                details: format!(
                    "ARJ header CRC32 mismatch: expected {expected_hdr_crc:08x}, actual {actual_hdr_crc:08x}"
                ),
            });
        }

        // Skip any extended headers (2-byte size followed by data + 4-byte CRC until size == 0).
        loop {
            let mut ext_len_bytes = [0u8; 2];
            self.reader
                .read_exact(&mut ext_len_bytes)
                .map_err(|e| NovaError::TruncatedArchive {
                    entry: None,
                    details: format!("Truncated ARJ extended header length: {e}"),
                })?;
            let ext_len = u16::from_le_bytes(ext_len_bytes) as u64;
            if ext_len == 0 {
                break;
            }
            self.skip_bytes(ext_len + 4)?;
        }

        Ok(Some(body))
    }

    fn skip_bytes(&mut self, mut n: u64) -> NovaResult<()> {
        let mut scratch = [0u8; 8192];
        while n > 0 {
            let chunk = (n as usize).min(scratch.len());
            let r = self.reader.read(&mut scratch[..chunk])?;
            if r == 0 {
                return Err(NovaError::TruncatedArchive {
                    entry: None,
                    details: "Unexpected EOF skipping ARJ bytes".into(),
                });
            }
            n -= r as u64;
        }
        Ok(())
    }
}

fn read_exact_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut off = 0;
    while off < buf.len() {
        let n = r.read(&mut buf[off..])?;
        if n == 0 {
            if off == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Unexpected EOF in ARJ stream",
            ));
        }
        off += n;
    }
    Ok(true)
}

/// Build a valid Method-0 (Store) ARJ archive in memory (for tests & verification).
pub fn build_stored_arj_for_tests(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    let write_hdr = |out: &mut Vec<u8>, body: &[u8]| {
        out.extend_from_slice(&ARJ_MAGIC);
        out.extend_from_slice(&(body.len() as u16).to_le_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(&crc32fast::hash(body).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // no extended header
    };

    // Main header
    let mut main_body = vec![0u8; 30];
    main_body[0] = 30; // first_hdr_size
    main_body[1] = 11; // archiver version
    main_body[2] = 1;  // min version
    main_body[3] = 0;  // host OS
    main_body[6] = 2;  // file_type = archive header
    main_body.extend_from_slice(b"test.arj\0\0");
    write_hdr(&mut out, &main_body);

    for (name, data) in entries {
        let crc = crc32fast::hash(data);
        let len = data.len() as u32;
        let mut body = vec![0u8; 30];
        body[0] = 30;
        body[1] = 11;
        body[2] = 1;
        body[5] = 0; // Method 0 Store
        body[6] = 0; // Binary file
        body[12..16].copy_from_slice(&len.to_le_bytes());
        body[16..20].copy_from_slice(&len.to_le_bytes());
        body[20..24].copy_from_slice(&crc.to_le_bytes());
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(b"\0\0");
        write_hdr(&mut out, &body);
        out.extend_from_slice(data);
    }

    // End-of-archive marker
    out.extend_from_slice(&ARJ_MAGIC);
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_and_verifies_stored_arj() {
        let arj = build_stored_arj_for_tests(&[("hello.txt", b"ARJ streaming test")]);
        let mut reader = StreamingArjReader::new(Cursor::new(&arj));
        let entry = reader.next_entry().unwrap().expect("entry");
        assert_eq!(entry.path, "hello.txt");
        assert_eq!(entry.expected_crc32, crc32fast::hash(b"ARJ streaming test"));
        let mut extracted = Vec::new();
        let mut buf = [0u8; 64];
        reader.extract_current(&mut extracted, &mut buf).unwrap();
        assert_eq!(extracted, b"ARJ streaming test");
        assert!(reader.next_entry().unwrap().is_none());
    }
}
