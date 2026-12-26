//! Hosts-file manipulation utilities.
//!
//! Handles atomic read-modify-write of the OS hosts file, isolating the
//! managed Veyonix block from user-owned entries.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use tokio::sync::Mutex;
use tracing::{debug, warn};

use veyonix_enforcement::EnforcementError;

/// Delimiter lines wrapping the global Veyonix-managed hosts block.
pub const MANAGED_BEGIN: &str = "# --- VEYONIX-MANAGED BEGIN ---";
pub const MANAGED_END: &str = "# --- VEYONIX-MANAGED END ---";

/// Independent delimiter lines for Focus Mode so lifting Focus Mode NEVER clobbers
/// permanent website filter blocks (T0K-RUST-011).
pub const FOCUS_MANAGED_BEGIN: &str = "# --- VEYONIX-FOCUS-MANAGED BEGIN ---";
pub const FOCUS_MANAGED_END: &str = "# --- VEYONIX-FOCUS-MANAGED END ---";

static HOSTS_WRITE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
static TMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Process-wide async mutex serializing hosts-file updates across global and focus enforcers.
pub fn hosts_write_mutex() -> &'static Mutex<()> {
    HOSTS_WRITE_LOCK.get_or_init(|| Mutex::new(()))
}

/// Return the platform-specific path to the OS hosts file.
pub fn hosts_path() -> PathBuf {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Ok(test_path) = std::env::var("VEYONIX_TEST_HOSTS_PATH") {
        return PathBuf::from(test_path);
    }

    #[cfg(windows)]
    {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        PathBuf::from(format!("{}\\System32\\drivers\\etc\\hosts", windir))
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// Read the hosts file and return its content split around the global managed block.
pub fn read_unmanaged(path: &Path) -> Result<(Vec<String>, Vec<String>), EnforcementError> {
    read_unmanaged_section(path, MANAGED_BEGIN, MANAGED_END)
}

/// Read the hosts file and return its content split around a named delimiter section.
pub fn read_unmanaged_section(
    path: &Path,
    begin_marker: &str,
    end_marker: &str,
) -> Result<(Vec<String>, Vec<String>), EnforcementError> {
    let content = std::fs::read_to_string(path).map_err(EnforcementError::Io)?;
    split_unmanaged_section(&content, begin_marker, end_marker)
}

#[cfg(test)]
fn split_unmanaged(content: &str) -> Result<(Vec<String>, Vec<String>), EnforcementError> {
    split_unmanaged_section(content, MANAGED_BEGIN, MANAGED_END)
}

fn split_unmanaged_section(
    content: &str,
    begin_marker: &str,
    end_marker: &str,
) -> Result<(Vec<String>, Vec<String>), EnforcementError> {
    let lines: Vec<&str> = content.lines().collect();

    let begin_pos = lines.iter().position(|l| l.trim() == begin_marker);
    let end_pos = lines.iter().position(|l| l.trim() == end_marker);

    match (begin_pos, end_pos) {
        (None, None) => {
            // No managed block yet — the whole file is "before"
            let before = lines.iter().map(|l| l.to_string()).collect();
            Ok((before, vec![]))
        }
        (Some(b), Some(e)) if b < e => {
            let before = lines[..b].iter().map(|l| l.to_string()).collect();
            let after = lines[e + 1..].iter().map(|l| l.to_string()).collect();
            Ok((before, after))
        }
        _ => {
            // Malformed (only one delimiter present) — log a warning and treat
            // the entire file as pre-existing content, discarding the stale marker.
            warn!(
                begin_marker,
                "hosts file has malformed Veyonix delimiters — treating section as unmanaged"
            );
            let before = lines
                .iter()
                .filter(|l| l.trim() != begin_marker && l.trim() != end_marker)
                .map(|l| l.to_string())
                .collect();
            Ok((before, vec![]))
        }
    }
}

/// Atomically write the hosts file with the global managed block.
pub fn write_with_block(
    path: &Path,
    before: &[String],
    managed_entries: &[String],
    after: &[String],
) -> Result<(), EnforcementError> {
    write_with_named_block(
        path,
        MANAGED_BEGIN,
        MANAGED_END,
        before,
        managed_entries,
        after,
    )
}

/// Atomically write the hosts file with a specific named delimiter section.
pub fn write_with_named_block(
    path: &Path,
    begin_marker: &str,
    end_marker: &str,
    before: &[String],
    managed_entries: &[String],
    after: &[String],
) -> Result<(), EnforcementError> {
    let mut lines: Vec<String> = Vec::new();

    // Preserve existing entries
    lines.extend_from_slice(before);

    // Ensure we don't leave a trailing blank line before the block
    if !lines.is_empty() && !lines.last().is_none_or(|l: &String| l.is_empty()) {
        lines.push(String::new());
    }

    if !managed_entries.is_empty() {
        lines.push(begin_marker.to_string());
        lines.extend_from_slice(managed_entries);
        lines.push(end_marker.to_string());
        lines.push(String::new()); // trailing newline after block
    }

    lines.extend_from_slice(after);

    let content = lines.join("\n");

    // T0K-RUST-012: Use a unique non-predictable temp filename in the same parent directory
    // instead of a static `hosts.veyonix.tmp` name to prevent collisions / race conditions.
    let seq = TMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("hosts");
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp_path = parent.join(format!(
        ".{file_name}.veyonix.{}.{}.{}.tmp",
        std::process::id(),
        seq,
        nanos
    ));

    // On Windows (T0E-WIN-001), use MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
    // with bounded retry on sharing violations so Defender real-time scanning never causes
    // transient rename failures (without weakening Defender or adding exclusions).
    std::fs::write(&tmp_path, &content).map_err(EnforcementError::Io)?;
    if let Err(e) = atomic_replace_hosts_file(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(EnforcementError::Io(e));
    }

    debug!(path = %path.display(), entries = managed_entries.len(), "hosts file updated");
    Ok(())
}

#[cfg(windows)]
fn atomic_replace_hosts_file(tmp_path: &Path, target_path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use std::thread;
    use std::time::Duration;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x0000_0001;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x0000_0008;
    const ERROR_ACCESS_DENIED: i32 = 5;
    const ERROR_SHARING_VIOLATION: i32 = 32;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(lp_existing: *const u16, lp_new: *const u16, dw_flags: u32) -> i32;
    }

    let src_wide: Vec<u16> = tmp_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = target_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    for attempt in 0..5u32 {
        let ok = unsafe {
            MoveFileExW(
                src_wide.as_ptr(),
                dst_wide.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok != 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error().unwrap_or_default();
        if (raw == ERROR_SHARING_VIOLATION || raw == ERROR_ACCESS_DENIED) && attempt < 4 {
            thread::sleep(Duration::from_millis(75 * u64::from(attempt + 1)));
            continue;
        }
        return Err(err);
    }
    Err(std::io::Error::other("MoveFileExW retry budget exhausted"))
}

#[cfg(not(windows))]
fn atomic_replace_hosts_file(tmp_path: &Path, target_path: &Path) -> std::io::Result<()> {
    std::fs::rename(tmp_path, target_path)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_NO_BLOCK: &str = "127.0.0.1 localhost\n::1 localhost";

    const SAMPLE_WITH_BLOCK: &str = "127.0.0.1 localhost\n\
        # --- VEYONIX-MANAGED BEGIN ---\n\
        0.0.0.0 youtube.com\n\
        0.0.0.0 www.youtube.com\n\
        # --- VEYONIX-MANAGED END ---\n\
        ::1 localhost";

    #[test]
    fn split_no_block() {
        let (before, after) = split_unmanaged(SAMPLE_NO_BLOCK).unwrap();
        assert_eq!(before, vec!["127.0.0.1 localhost", "::1 localhost"]);
        assert!(after.is_empty());
    }

    #[test]
    fn split_with_block() {
        let (before, after) = split_unmanaged(SAMPLE_WITH_BLOCK).unwrap();
        assert_eq!(before, vec!["127.0.0.1 localhost"]);
        assert_eq!(after, vec!["::1 localhost"]);
    }

    #[test]
    fn roundtrip_empty_managed() {
        let before = vec!["127.0.0.1 localhost".to_string()];
        let after = vec!["::1 localhost".to_string()];
        let managed: Vec<String> = vec![];

        // Write without block (empty managed)
        let tmp = std::env::temp_dir().join("veyonix_test_hosts");
        std::fs::write(&tmp, "127.0.0.1 localhost\n::1 localhost").unwrap();
        write_with_block(&tmp, &before, &managed, &after).unwrap();

        // No managed block should appear in the file
        let full = std::fs::read_to_string(&tmp).unwrap();
        assert!(!full.contains(MANAGED_BEGIN), "no managed block expected");
        assert!(
            full.contains("127.0.0.1 localhost"),
            "before content preserved"
        );
        assert!(full.contains("::1 localhost"), "after content preserved");

        // When there's no delimiter, read_unmanaged returns everything in `before`
        let (b2, a2) = read_unmanaged(&tmp).unwrap();
        assert!(b2.iter().any(|l| l.contains("127.0.0.1")));
        assert!(b2.iter().any(|l| l.contains("::1")));
        assert!(a2.is_empty(), "no `after` section when no delimiter block");

        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn roundtrip_with_managed() {
        let before = vec!["127.0.0.1 localhost".to_string()];
        let after = vec![];
        let managed = vec!["0.0.0.0 reddit.com".to_string()];

        let tmp = std::env::temp_dir().join("veyonix_test_hosts2");
        std::fs::write(&tmp, "127.0.0.1 localhost").unwrap();
        write_with_block(&tmp, &before, &managed, &after).unwrap();

        let full = std::fs::read_to_string(&tmp).unwrap();
        assert!(full.contains(MANAGED_BEGIN));
        assert!(full.contains("0.0.0.0 reddit.com"));
        assert!(full.contains(MANAGED_END));
        let _ = std::fs::remove_file(&tmp);
    }
}
