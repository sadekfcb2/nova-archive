use nova_compress::{CompressionRequest, create_archive};
use nova_core::{ArchiveFormat, CompressionLevel};
use nova_engine::{OperationCallbacks, OperationControl};
use nova_extract::{DestinationMode, ExtractionRequest, run_extraction};
use nova_platform::current_process_memory;
use std::fs::File;
use std::io::Write;
use tempfile::tempdir;

#[test]
fn bounded_memory_streaming_extraction_of_32mb_archive() {
    let tmp = tempdir().unwrap();
    let src_file = tmp.path().join("large_stream.bin");

    // Stream-generate 32 MiB pseudo-random file in 64 KiB chunks.
    {
        let mut f = File::create(&src_file).unwrap();
        let mut chunk = vec![0u8; 64 * 1024];
        let mut state: u64 = 0xCAFE_BABE_1337_0001;
        for _ in 0..512 {
            for b in &mut chunk {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                *b = (state >> 32) as u8;
            }
            f.write_all(&chunk).unwrap();
        }
    }

    let zip_path = tmp.path().join("stream32.zip");
    let mut c_req = CompressionRequest::new(vec![src_file], &zip_path, ArchiveFormat::Zip);
    c_req.level = CompressionLevel::Fastest;
    create_archive(&c_req, &OperationCallbacks::default(), &OperationControl::default()).unwrap();

    let mem_before = current_process_memory();
    let out_dir = tmp.path().join("out");
    let e_req = ExtractionRequest::new(&zip_path, DestinationMode::SelectedFolder(out_dir));
    let rep = run_extraction(&e_req, &OperationCallbacks::default(), &OperationControl::default())
        .unwrap();
    let mem_after = current_process_memory();

    assert!(rep.is_clean());
    assert_eq!(rep.verified_count, 1);

    // Ensure streaming extraction did not buffer the 32 MiB payload in RAM!
    #[cfg(windows)]
    {
        let delta_bytes = mem_after
            .working_set_bytes
            .saturating_sub(mem_before.working_set_bytes);
        assert!(
            delta_bytes < 16 * 1024 * 1024,
            "Working set grew by {} bytes during 32 MiB streaming extraction (expected bounded < 16 MiB)",
            delta_bytes
        );
    }
}
