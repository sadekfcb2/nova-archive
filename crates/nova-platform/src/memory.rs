use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ProcessMemoryStats {
    pub working_set_bytes: u64,
    pub peak_working_set_bytes: u64,
    pub pagefile_usage_bytes: u64,
}

/// Query exact process memory counters from Windows via `GetProcessMemoryInfo`.
#[cfg(windows)]
pub fn current_process_memory() -> ProcessMemoryStats {
    use std::mem::size_of;
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::Threading::GetCurrentProcess;

    let mut counters = PROCESS_MEMORY_COUNTERS {
        cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        ..Default::default()
    };

    // SAFETY: `GetCurrentProcess()` returns the valid pseudo-handle for the current process,
    // and `counters` is a properly initialized `PROCESS_MEMORY_COUNTERS` struct with `cb` set
    // to its exact byte size.
    let ok = unsafe {
        GetProcessMemoryInfo(
            GetCurrentProcess(),
            &mut counters as *mut PROCESS_MEMORY_COUNTERS,
            size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
        )
    };

    if ok.is_ok() {
        ProcessMemoryStats {
            working_set_bytes: counters.WorkingSetSize as u64,
            peak_working_set_bytes: counters.PeakWorkingSetSize as u64,
            pagefile_usage_bytes: counters.PagefileUsage as u64,
        }
    } else {
        ProcessMemoryStats::default()
    }
}

#[cfg(not(windows))]
pub fn current_process_memory() -> ProcessMemoryStats {
    ProcessMemoryStats::default()
}
