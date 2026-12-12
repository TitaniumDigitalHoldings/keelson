//! The C interface to the update agent, for the QNX resource manager
//! `keelsond` (`qnx/keelsond/keelsond.c`). It is the only crate in the
//! workspace with `unsafe` code (RULEBOOK R1): each block converts a pointer
//! from C and says why that is sound. The header is `include/keelson.h`.
//!
//! Every function takes the handle from [`keelson_open`]. Nothing unwinds into
//! C: the workspace lints deny the usual sources of panics, and a panic in an
//! `extern "C"` function aborts the process instead of unwinding.

#![deny(unsafe_op_in_unsafe_fn, clippy::undocumented_unsafe_blocks)]

use std::ffi::{c_char, c_int, CStr};
use std::ptr;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use updater::{Config, ServiceAccount, Updater};

/// The agent behind the C handle.
pub struct Keelson {
    updater: Updater<ServiceAccount>,
}

/// Opens the agent from the configuration file at `config_path`, for a
/// service that runs as `service_uid`:`service_gid`. On failure returns
/// null and writes a NUL-terminated reason into `error` (at most
/// `error_len` bytes, truncated if needed).
///
/// # Safety
///
/// `config_path` must be a valid NUL-terminated string. `error` must be
/// null or point to `error_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn keelson_open(
    config_path: *const c_char,
    service_uid: c_int,
    service_gid: c_int,
    error: *mut c_char,
    error_len: usize,
) -> *mut Keelson {
    if config_path.is_null() {
        // SAFETY: the caller guarantees `error` is null or `error_len` writable bytes.
        unsafe { copy_out("no configuration path", error.cast(), error_len) };
        return ptr::null_mut();
    }
    // SAFETY: checked non-null above; the caller guarantees NUL termination.
    let path = unsafe { CStr::from_ptr(config_path) };
    match open(path, service_uid, service_gid) {
        Ok(updater) => Box::into_raw(Box::new(Keelson { updater })),
        Err(reason) => {
            // SAFETY: as above.
            unsafe { copy_out(&reason, error.cast(), error_len) };
            ptr::null_mut()
        }
    }
}

fn open(path: &CStr, uid: c_int, gid: c_int) -> Result<Updater<ServiceAccount>, String> {
    let path = path
        .to_str()
        .map_err(|_| "configuration path is not UTF-8".to_owned())?;
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let config = Config::parse(&bytes).map_err(|e| e.to_string())?;
    let service = ServiceAccount {
        uid,
        gid,
        pid_file: config.launcher_pid_file.clone(),
    };
    Updater::open(config, service).map_err(|e| e.to_string())
}

/// Runs one update check. Returns 0 when the check ran (its outcome is in
/// the status), -1 if the agent itself failed or `handle` is null.
///
/// # Safety
///
/// `handle` must be null or a live pointer from [`keelson_open`], not used
/// by another thread during the call.
#[no_mangle]
pub unsafe extern "C" fn keelson_check(handle: *mut Keelson) -> c_int {
    // SAFETY: the caller guarantees a live, unshared handle or null.
    let Some(keelson) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    status_code(keelson.updater.check(unix_now()).map(drop))
}

/// Takes a health report from the service, naming the slot (`slot-a` or
/// `slot-b`) it was started from. Returns 0 when handled (a report that
/// confirms nothing is still handled; the status says why), -1 on failure
/// or a null `handle` or `slot`.
///
/// # Safety
///
/// As for [`keelson_check`]; `slot` must be null or a valid NUL-terminated
/// string.
#[no_mangle]
pub unsafe extern "C" fn keelson_healthy(handle: *mut Keelson, slot: *const c_char) -> c_int {
    // SAFETY: the caller guarantees a live, unshared handle or null.
    let Some(keelson) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    if slot.is_null() {
        return -1;
    }
    // SAFETY: checked non-null above; the caller guarantees NUL termination.
    let slot = unsafe { CStr::from_ptr(slot) }.to_string_lossy();
    status_code(keelson.updater.healthy(&slot).map(drop))
}

/// Call about once a second: keeps `current` where the state says, and
/// ends a trial whose window has passed. Returns 1 if it rolled back, 0 if
/// there was nothing to do, -1 on failure or a null `handle`.
///
/// # Safety
///
/// As for [`keelson_check`].
#[no_mangle]
pub unsafe extern "C" fn keelson_tick(handle: *mut Keelson) -> c_int {
    // SAFETY: the caller guarantees a live, unshared handle or null.
    let Some(keelson) = (unsafe { handle.as_mut() }) else {
        return -1;
    };
    match keelson.updater.tick(Instant::now()) {
        Ok(Some(_)) => 1,
        Ok(None) => 0,
        Err(_) => -1,
    }
}

/// Writes the status text, NUL-terminated and truncated to fit, into `buf`
/// (`len` bytes). Returns the full length of the text without the NUL, so
/// a caller can tell it was truncated. Returns 0 for a null `handle`.
///
/// # Safety
///
/// `handle` must be null or a live pointer from [`keelson_open`]. `buf`
/// must be null or point to `len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn keelson_status(
    handle: *const Keelson,
    buf: *mut c_char,
    len: usize,
) -> usize {
    // SAFETY: the caller guarantees a live handle or null.
    let Some(keelson) = (unsafe { handle.as_ref() }) else {
        return 0;
    };
    let status = keelson.updater.status();
    // SAFETY: the caller guarantees `buf` is null or `len` writable bytes.
    unsafe { copy_out(&status, buf.cast(), len) };
    status.len()
}

/// Closes the agent and frees the handle. Null is ignored.
///
/// # Safety
///
/// `handle` must be null or a pointer from [`keelson_open`] that is not
/// used again.
#[no_mangle]
pub unsafe extern "C" fn keelson_close(handle: *mut Keelson) {
    if !handle.is_null() {
        // SAFETY: the pointer came from Box::into_raw in keelson_open and
        // the caller gives up its use here.
        drop(unsafe { Box::from_raw(handle) });
    }
}

fn status_code(result: Result<(), updater::AgentError>) -> c_int {
    match result {
        Ok(()) => 0,
        Err(_) => -1,
    }
}

/// Seconds since 1970 from the system clock; a clock before 1970 reads as 0.
fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| {
            i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
        })
}

/// Copies as much of `text` as fits into `buf` (`len` bytes) and adds a NUL.
///
/// # Safety
///
/// `buf` must be null or point to `len` writable bytes.
unsafe fn copy_out(text: &str, buf: *mut u8, len: usize) {
    let Some(room) = len.checked_sub(1) else {
        return;
    };
    if buf.is_null() {
        return;
    }
    let count = text.len().min(room);
    // SAFETY: `count < len`, so `count` bytes plus the NUL at `buf + count`
    // stay inside the caller's `len` bytes. Every caller passes a string this
    // crate has just built (a status or an error message), so `text` cannot
    // overlap the caller's buffer.
    unsafe {
        ptr::copy_nonoverlapping(text.as_ptr(), buf, count);
        buf.add(count).write(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_c_string(buf: &[u8]) -> &str {
        CStr::from_bytes_until_nul(buf).unwrap().to_str().unwrap()
    }

    #[test]
    fn copy_out_truncates_and_always_terminates() {
        let mut buf = [0xff_u8; 6];
        // SAFETY: `buf` has 6 writable bytes.
        unsafe { copy_out("dashboard", buf.as_mut_ptr(), buf.len()) };
        assert_eq!(read_c_string(&buf), "dashb");
        let mut one = [0xff_u8; 1];
        // SAFETY: `one` has 1 writable byte.
        unsafe { copy_out("x", one.as_mut_ptr(), one.len()) };
        assert_eq!(one, [0]);
        // SAFETY: a zero length writes nothing, even through a null pointer.
        unsafe { copy_out("x", ptr::null_mut(), 0) };
    }

    #[test]
    fn open_reports_why_it_failed() {
        let mut error = [0_u8; 128];
        let path = c"/nonexistent/keelson.json";
        // SAFETY: `path` is NUL-terminated and `error` has 128 writable bytes.
        let handle = unsafe {
            keelson_open(
                path.as_ptr(),
                62,
                62,
                error.as_mut_ptr().cast(),
                error.len(),
            )
        };
        assert!(handle.is_null());
        assert!(read_c_string(&error).starts_with("/nonexistent/keelson.json: "));
    }

    #[test]
    fn null_handles_are_refused_not_dereferenced() {
        let mut buf = [0_u8; 8];
        // SAFETY: every function documents null as an accepted handle.
        unsafe {
            assert_eq!(keelson_check(ptr::null_mut()), -1);
            assert_eq!(keelson_healthy(ptr::null_mut(), c"slot-a".as_ptr()), -1);
            assert_eq!(keelson_tick(ptr::null_mut()), -1);
            assert_eq!(
                keelson_status(ptr::null(), buf.as_mut_ptr().cast(), buf.len()),
                0
            );
            keelson_close(ptr::null_mut());
            assert!(keelson_open(ptr::null(), 62, 62, ptr::null_mut(), 0).is_null());
        }
    }
}
