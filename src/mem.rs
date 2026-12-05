//! Best-effort memory hygiene for secrets (SPEC §8.5): page locking, stack scrubbing, no core dumps.
//!
//! Everything here is fail-open: if the OS refuses (e.g. `RLIMIT_MEMLOCK` too small), encryption still works and
//! the caller can ask whether locking succeeded and warn the user.

use zeroize::Zeroize;

/// Size of the stack region overwritten by [`scrub_stack`]. Component crates keep their temporaries (seeds,
/// sampled secrets, decoded messages) on the stack; this overwrites the area below the caller's frame that those
/// calls used. 256 KiB covers the deepest component call measured (FrodoKEM-1344 keeps its matrices on the heap).
/// 64 KiB: safe on threads with small stacks (musl default 128 KiB); best effort only, no guarantee that every
/// callee frame is covered (review).
const SCRUB_BYTES: usize = 64 * 1024;

/// Overwrite the stack area below the current frame with zeros (best effort, safe Rust).
#[inline(never)]
pub fn scrub_stack() {
    let mut buf = [0u8; SCRUB_BYTES];
    buf.zeroize();
    core::hint::black_box(&buf);
}

/// Lock the pages holding `data` in RAM (no swap). `None` if the OS refused.
pub fn lock(data: &[u8]) -> Option<region::LockGuard> {
    if data.is_empty() {
        return None;
    }
    region::lock(data.as_ptr(), data.len()).ok()
}

/// Harden the current process (CLI): no core dumps, not dumpable/ptrace-able by same-uid processes on Linux.
/// Returns false if any step failed.
pub fn harden_process() -> bool {
    use rustix::process::{Resource, Rlimit, setrlimit};
    let core = setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .is_ok();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let dumpable =
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)
            .is_ok();
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let dumpable = true;
    core && dumpable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lock_small_buffer() {
        let b = Box::new([7u8; 4096]);
        // On CI/containers RLIMIT_MEMLOCK may be tiny; locking 4 KiB must normally succeed.
        assert!(
            lock(&b[..]).is_some(),
            "mlock of one page failed (RLIMIT_MEMLOCK?)"
        );
        scrub_stack();
    }
}
