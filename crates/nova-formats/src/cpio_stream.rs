//! Pure-Rust constant-memory streaming CPIO (`newc` / `crc` / `odc`) reader and writer.
//! Never loads the archive into RAM; reads and writes entry payloads directly via bounded streams.

use chrono::{DateTime, Utc};
use nova_core::{EntryKind, NovaError, NovaResult};
use std::io::{self, Read, Write};

const NEWC_MAGIC: &[u8; 6] = b"070701";
const CRC_MAGIC: &[u8; 6] = b"070702";
const ODC_MAGIC: &[u8; 6] = b"070707";
const TRAILER_NAME: &str = "TRAILER!!!";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioVariant {
    Newc,
    Crc,
    Odc,
}

#[derive(Debug, Clone)]
pub struct CpioHeader {
    pub variant: CpioVariant,
    pub path: String,
    pub kind: EntryKind,
    pub mode: u32,
    pub size: u64,
    pub modified: Option<DateTime<Utc>>,
    pub expected_checksum: Option<u32>,
}

/// Streaming CPIO reader over any `Read` source with bounded memory usage.
pub struct StreamingCpioReader<R: Read> {
    reader: R,
    finished: bool,
    pending_payload: u64,
    pending_padding: u64,
}

impl<R: Read> StreamingCpioReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            reader,
            finished: false,
            pending_payload: 0,
            pending_padding: 0,
        }
    }

    /// Skip any unread bytes from the previous entry and read the next CPIO entry header.
    pub fn next_header(&mut self) -> NovaResult<Option<CpioHeader>> {
        if self.finished {
            return Ok(None);
        }
        // Drain any remaining payload + alignment padding from the previous entry.
        self.skip_bytes(self.pending_payload + self.pending_padding)?;
        self.pending_payload = 0;
        self.pending_padding = 0;

        let mut magic = [0u8; 6];
        match read_exact_or_eof(&mut self.reader, &mut magic)? {
            false => {
                self.finished = true;
                return Ok(None);
            }
            true => {}
        }

        if &magic == NEWC_MAGIC || &magic == CRC_MAGIC {
            let variant = if &magic == CRC_MAGIC {
                CpioVariant::Crc
            } else {
                CpioVariant::Newc
            };
            let mut rest = [0u8; 104]; // 13 * 8 hex ASCII fields
            self.reader
                .read_exact(&mut rest)
                .map_err(|e| NovaError::TruncatedArchive {
                    entry: None,
                    details: format!("Truncated CPIO newc/crc header: {e}"),
                })?;

            let mode = parse_hex_u32(&rest[8..16])?;
            let mtime = parse_hex_u32(&rest[40..48])?;
            let filesize = parse_hex_u32(&rest[48..56])? as u64;
            let namesize = parse_hex_u32(&rest[88..96])? as usize;
            let check = parse_hex_u32(&rest[96..104])?;

            if namesize == 0 || namesize > 64 * 1024 {
                return Err(NovaError::DamagedHeader {
                    details: format!("Invalid CPIO filename length: {namesize}"),
                });
            }

            let mut name_buf = vec![0u8; namesize];
            self.reader
                .read_exact(&mut name_buf)
                .map_err(|e| NovaError::TruncatedArchive {
                    entry: None,
                    details: format!("Truncated CPIO filename: {e}"),
                })?;

            // Header + filename padded to 4-byte boundary.
            let header_plus_name = 110 + namesize;
            let name_pad = (4 - (header_plus_name % 4)) % 4;
            self.skip_bytes(name_pad as u64)?;

            let name = String::from_utf8_lossy(
                name_buf
                    .strip_suffix(&[0])
                    .unwrap_or(&name_buf),
            )
            .into_owned();

            if name == TRAILER_NAME {
                self.finished = true;
                return Ok(None);
            }

            let data_pad = (4 - (filesize % 4)) % 4;
            self.pending_payload = filesize;
            self.pending_padding = data_pad;

            Ok(Some(CpioHeader {
                variant,
                path: name,
                kind: mode_to_kind(mode),
                mode,
                size: filesize,
                modified: DateTime::from_timestamp(i64::from(mtime), 0),
                expected_checksum: (variant == CpioVariant::Crc).then_some(check),
            }))
        } else if &magic == ODC_MAGIC {
            let mut rest = [0u8; 70];
            self.reader
                .read_exact(&mut rest)
                .map_err(|e| NovaError::TruncatedArchive {
                    entry: None,
                    details: format!("Truncated CPIO odc header: {e}"),
                })?;
            let mode = parse_oct_u32(&rest[12..18])?;
            let mtime = parse_oct_u64(&rest[42..53])?;
            let namesize = parse_oct_u32(&rest[53..59])? as usize;
            let filesize = parse_oct_u64(&rest[59..70])?;

            if namesize == 0 || namesize > 64 * 1024 {
                return Err(NovaError::DamagedHeader {
                    details: format!("Invalid CPIO odc filename length: {namesize}"),
                });
            }

            let mut name_buf = vec![0u8; namesize];
            self.reader
                .read_exact(&mut name_buf)
                .map_err(|e| NovaError::TruncatedArchive {
                    entry: None,
                    details: format!("Truncated CPIO odc filename: {e}"),
                })?;

            let name = String::from_utf8_lossy(
                name_buf
                    .strip_suffix(&[0])
                    .unwrap_or(&name_buf),
            )
            .into_owned();

            if name == TRAILER_NAME {
                self.finished = true;
                return Ok(None);
            }

            self.pending_payload = filesize;
            self.pending_padding = 0;

            Ok(Some(CpioHeader {
                variant: CpioVariant::Odc,
                path: name,
                kind: mode_to_kind(mode),
                mode,
                size: filesize,
                modified: DateTime::from_timestamp(mtime as i64, 0),
                expected_checksum: None,
            }))
        } else {
            Err(NovaError::DamagedHeader {
                details: format!("Unrecognized CPIO header magic: {:02x?}", magic),
            })
        }
    }

    /// Stream the current entry's payload bytes into `sink` using a caller-provided bounded buffer.
    pub fn copy_current_payload<W: Write>(
        &mut self,
        sink: &mut W,
        buf: &mut [u8],
    ) -> NovaResult<u64> {
        let mut remaining = self.pending_payload;
        let mut total = 0u64;
        while remaining > 0 {
            let to_read = (remaining as usize).min(buf.len());
            let n = self.reader.read(&mut buf[..to_read]).map_err(|e| {
                NovaError::TruncatedArchive {
                    entry: None,
                    details: format!("Unexpected error reading CPIO payload: {e}"),
                }
            })?;
            if n == 0 {
                return Err(NovaError::TruncatedArchive {
                    entry: None,
                    details: format!(
                        "Unexpected EOF reading CPIO payload ({remaining} bytes remaining)"
                    ),
                });
            }
            sink.write_all(&buf[..n])?;
            remaining -= n as u64;
            self.pending_payload -= n as u64;
            total += n as u64;
        }
        // Consume 4-byte alignment padding right after payload.
        let pad = self.pending_padding;
        self.pending_padding = 0;
        self.skip_bytes(pad)?;
        Ok(total)
    }

    fn skip_bytes(&mut self, mut n: u64) -> NovaResult<()> {
        let mut scratch = [0u8; 8192];
        while n > 0 {
            let chunk = (n as usize).min(scratch.len());
            let read = self.reader.read(&mut scratch[..chunk]).map_err(|e| {
                NovaError::TruncatedArchive {
                    entry: None,
                    details: format!("Truncated CPIO stream while skipping: {e}"),
                }
            })?;
            if read == 0 {
                return Err(NovaError::TruncatedArchive {
                    entry: None,
                    details: "Unexpected EOF in CPIO archive".to_string(),
                });
            }
            n -= read as u64;
        }
        Ok(())
    }
}

/// Streaming CPIO SVR4 `crc` (`070702`) writer with per-file additive 32-bit checksums.
pub struct StreamingCpioWriter<W: Write> {
    writer: W,
    next_ino: u32,
}

impl<W: Write> StreamingCpioWriter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer,
            next_ino: 1,
        }
    }

    pub fn add_directory(&mut self, path: &str, mtime: u32) -> NovaResult<()> {
        self.write_header(path, 0o040755, 0, mtime, 0)?;
        Ok(())
    }

    /// Stream an input reader into the CPIO archive (requires known `size` and precomputed `checksum`
    /// or `0` for `newc`).
    pub fn add_file_streaming<R: Read>(
        &mut self,
        path: &str,
        mut input: R,
        size: u64,
        mtime: u32,
        crc_sum32: u32,
        buf: &mut [u8],
    ) -> NovaResult<u64> {
        if size > u32::MAX as u64 {
            return Err(NovaError::UnsupportedFormat {
                details: "CPIO SVR4 newc/crc format supports individual files up to 4 GiB".into(),
            });
        }
        self.write_header(path, 0o100644, size as u32, mtime, crc_sum32)?;
        let mut written = 0u64;
        while written < size {
            let to_read = ((size - written) as usize).min(buf.len());
            let n = input.read(&mut buf[..to_read])?;
            if n == 0 {
                break;
            }
            self.writer.write_all(&buf[..n])?;
            written += n as u64;
        }
        let pad = (4 - (written % 4)) % 4;
        if pad > 0 {
            self.writer.write_all(&[0u8; 4][..pad as usize])?;
        }
        Ok(written)
    }

    pub fn finish(mut self) -> NovaResult<W> {
        self.write_header(TRAILER_NAME, 0, 0, 0, 0)?;
        self.writer.flush()?;
        Ok(self.writer)
    }

    fn write_header(
        &mut self,
        name: &str,
        mode: u32,
        filesize: u32,
        mtime: u32,
        check: u32,
    ) -> NovaResult<()> {
        let ino = self.next_ino;
        self.next_ino = self.next_ino.wrapping_add(1);
        let name_bytes = name.as_bytes();
        let namesize = (name_bytes.len() + 1) as u32;
        let header = format!(
            "070702{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}{:08X}",
            ino, mode, 0u32, 0u32, 1u32, mtime, filesize, 0u32, 0u32, 0u32, 0u32, namesize, check
        );
        self.writer.write_all(header.as_bytes())?;
        self.writer.write_all(name_bytes)?;
        self.writer.write_all(&[0u8])?;
        let header_plus_name = 110 + namesize as usize;
        let pad = (4 - (header_plus_name % 4)) % 4;
        if pad > 0 {
            self.writer.write_all(&[0u8; 4][..pad])?;
        }
        Ok(())
    }
}

fn mode_to_kind(mode: u32) -> EntryKind {
    match mode & 0o170000 {
        0o040000 => EntryKind::Directory,
        0o120000 => EntryKind::Symlink,
        0o100000 | 0 => EntryKind::File,
        _ => EntryKind::Other,
    }
}

fn parse_hex_u32(slice: &[u8]) -> NovaResult<u32> {
    let s = std::str::from_utf8(slice).map_err(|_| NovaError::DamagedHeader {
        details: "Non-UTF8 hex field in CPIO header".into(),
    })?;
    u32::from_str_radix(s, 16).map_err(|_| NovaError::DamagedHeader {
        details: format!("Invalid hex field '{s}' in CPIO header"),
    })
}

fn parse_oct_u32(slice: &[u8]) -> NovaResult<u32> {
    let s = std::str::from_utf8(slice).map_err(|_| NovaError::DamagedHeader {
        details: "Non-UTF8 octal field in CPIO odc header".into(),
    })?;
    u32::from_str_radix(s, 8).map_err(|_| NovaError::DamagedHeader {
        details: format!("Invalid octal field '{s}' in CPIO odc header"),
    })
}

fn parse_oct_u64(slice: &[u8]) -> NovaResult<u64> {
    let s = std::str::from_utf8(slice).map_err(|_| NovaError::DamagedHeader {
        details: "Non-UTF8 octal field in CPIO odc header".into(),
    })?;
    u64::from_str_radix(s, 8).map_err(|_| NovaError::DamagedHeader {
        details: format!("Invalid octal field '{s}' in CPIO odc header"),
    })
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
                "Unexpected EOF reading CPIO header",
            ));
        }
        off += n;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn roundtrip_streaming_cpio_crc() {
        let payload = b"NOVA Archive streaming CPIO test payload!";
        let expected_sum: u32 = payload.iter().fold(0u32, |a, &b| a.wrapping_add(u32::from(b)));

        let mut archive_bytes = Vec::new();
        {
            let mut writer = StreamingCpioWriter::new(&mut archive_bytes);
            let mut buf = [0u8; 64];
            writer
                .add_file_streaming(
                    "dir/hello.txt",
                    Cursor::new(payload),
                    payload.len() as u64,
                    1_700_000_000,
                    expected_sum,
                    &mut buf,
                )
                .unwrap();
            writer.finish().unwrap();
        }

        let mut reader = StreamingCpioReader::new(Cursor::new(&archive_bytes));
        let hdr = reader.next_header().unwrap().expect("header present");
        assert_eq!(hdr.path, "dir/hello.txt");
        assert_eq!(hdr.size, payload.len() as u64);
        assert_eq!(hdr.expected_checksum, Some(expected_sum));

        let mut out = Vec::new();
        let mut buf = [0u8; 32];
        reader.copy_current_payload(&mut out, &mut buf).unwrap();
        assert_eq!(out, payload);
        assert!(reader.next_header().unwrap().is_none());
    }
}
