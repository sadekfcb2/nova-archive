use nova_core::{Language, format_bytes};
use nova_extract::{
    DEFAULT_STREAM_BUFFER_BYTES, prototype_extract_single_zip_entry, prototype_list_zip,
};
use std::fs::File;
use std::io::Write;
use tempfile::tempdir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn main() -> anyhow::Result<()> {
    let tmp = tempdir()?;
    let archive_path = tmp.path().join("nova_phase2_demo.zip");
    let extract_dir = tmp.path().join("extracted");

    // Generate a 32 MiB ZIP archive directly via streaming chunks (never allocating 32 MiB at once!)
    {
        let file = File::create(&archive_path)?;
        let mut writer = ZipWriter::new(file);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);

        writer.start_file("readme.txt", opts)?;
        writer.write_all(b"NOVA Archive Phase 2 Streaming Prototype\n")?;

        writer.start_file("stream_32mb.bin", opts)?;
        let mut chunk = vec![0u8; 64 * 1024];
        let mut state: u64 = 0x1234_5678_9ABC_DEF0;
        for _ in 0..512 {
            for b in &mut chunk {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                *b = (state >> 33) as u8;
            }
            writer.write_all(&chunk)?;
        }
        writer.finish()?;
    }

    println!("=== NOVA Archive Phase 2 Prototype ===");
    let entries = prototype_list_zip(&archive_path)?;
    println!("Listed {} entries:", entries.len());
    for e in &entries {
        println!(
            "  - {} | size={} | method={} | expected CRC32={}",
            e.path,
            format_bytes(e.uncompressed_size, Language::En),
            e.compression_method,
            e.expected_checksum_hex.as_deref().unwrap_or("-")
        );
    }

    let result = prototype_extract_single_zip_entry(
        &archive_path,
        "stream_32mb.bin",
        &extract_dir,
        DEFAULT_STREAM_BUFFER_BYTES,
    )?;

    println!(
        "Extracted '{}' in {} ms | status={:?} | CRC32={}",
        result.verification.entry_path,
        result.duration_ms,
        result.verification.status,
        result
            .verification
            .calculated_checksum
            .as_deref()
            .unwrap_or("-")
    );
    println!(
        "Process Working Set: before={} -> after={} | Peak Working Set={}",
        format_bytes(result.memory_before.working_set_bytes, Language::En),
        format_bytes(result.memory_after.working_set_bytes, Language::En),
        format_bytes(result.memory_after.peak_working_set_bytes, Language::En),
    );
    Ok(())
}
