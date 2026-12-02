// SPDX-License-Identifier: Apache-2.0
use nix::libc;
use std::{
    ffi::OsStr,
    fs::OpenOptions,
    io::Write,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
};

pub(super) fn enabled() -> bool {
    std::env::var_os("ONB17_AZURE_PUBLIC_BOOT_DIAGNOSTICS").as_deref() == Some(OsStr::new("1"))
}

pub(super) fn control(phase: &'static str, errno: Option<i32>) {
    emit(phase, errno);
    // Console writes must not affect the bootstrap result.
    if let Err(error) = writeln!(std::io::stderr().lock(), "ONB17_AZURE_CONTROL {phase}") {
        emit("CONTROL_STDERR_UNAVAILABLE", error.raw_os_error());
    }
}

// The signed public diagnostic image exits before accepting a capsule.
// Emit only fixed checkpoints and errno from the failing syscall.
pub(super) fn emit(phase: &'static str, errno: Option<i32>) {
    let record = match errno {
        Some(code) => format!("<5>ONB17_AZURE_CDH {phase} errno={code}\n"),
        None => format!("<5>ONB17_AZURE_CDH {phase}\n"),
    };
    emit_record(&record);
}

pub(super) fn maa_client_exit(
    code: u8,
    checkpoint: &'static str,
    http_status: Option<u16>,
    service_error: Option<&'static str>,
) {
    let http = http_status.map_or_else(String::new, |code| format!(" http={code}"));
    let reason = service_error.map_or_else(String::new, |code| format!(" service_error={code}"));
    let record =
        format!("ONB17_AZURE_MAA_CLIENT_EXIT {code} checkpoint={checkpoint}{http}{reason}");
    let _ = writeln!(std::io::stderr().lock(), "{record}");
    emit_record(&format!("<5>{record}\n"));
}

fn emit_record(record: &str) {
    if !enabled() {
        return;
    }
    let Ok(mut log) = OpenOptions::new()
        .write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open("/dev/kmsg")
    else {
        return;
    };
    let Ok(info) = log.metadata() else { return };
    if !info.file_type().is_char_device()
        || libc::major(info.rdev()) != 1
        || libc::minor(info.rdev()) != 11
    {
        return;
    }
    let _ = log.write_all(record.as_bytes());
}
