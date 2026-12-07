//! The process's peak resident set size (Linux only), for the memory check
//! of the dataset build: the snapshot indexes sort in RAM
//! (`temp_store = MEMORY`), so the build's peak grows with the data.
//!
//! [`reset_peak`] writes `5` to `/proc/self/clear_refs` (resets `VmHWM` to
//! the current RSS, Linux 4.0+); [`peak_mib`] reads `VmHWM` from
//! `/proc/self/status`. The peak is process-wide: a measurement is only
//! meaningful when nothing else in the process allocates at the same time
//! (the bench builds on one thread; the RSS test has its own binary).
//!
//! On other systems both return `Unsupported`, and the bench refuses to run.

use std::io;

/// The bench can measure memory here.
pub const SUPPORTED: bool = cfg!(target_os = "linux");

/// Resets the process's peak RSS to its current RSS.
#[cfg(target_os = "linux")]
pub fn reset_peak() -> io::Result<()> {
    std::fs::write("/proc/self/clear_refs", "5")
}

/// The process's peak RSS since the last [`reset_peak`], in MiB (rounded
/// up).
#[cfg(target_os = "linux")]
pub fn peak_mib() -> io::Result<u64> {
    let status = std::fs::read_to_string("/proc/self/status")?;
    parse_hwm_kib(&status)
        .map(|kib| kib.div_ceil(1024))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no VmHWM line"))
}

#[cfg(not(target_os = "linux"))]
pub fn reset_peak() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "peak RSS is measured on Linux only",
    ))
}

#[cfg(not(target_os = "linux"))]
pub fn peak_mib() -> io::Result<u64> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "peak RSS is measured on Linux only",
    ))
}

/// `VmHWM:     123456 kB` → 123456.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_hwm_kib(status: &str) -> Option<u64> {
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let mut it = line["VmHWM:".len()..].split_whitespace();
    let n = it.next()?.parse().ok()?;
    (it.next()? == "kB").then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_vm_hwm() {
        let s = "Name:\tx\nVmPeak:\t  9 kB\nVmHWM:\t    2049 kB\nVmRSS:\t 1 kB\n";
        assert_eq!(parse_hwm_kib(s), Some(2049));
        assert_eq!(parse_hwm_kib("VmHWM: 12 MB\n"), None);
        assert_eq!(parse_hwm_kib("VmRSS: 12 kB\n"), None);
    }
}
