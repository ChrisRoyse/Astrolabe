//! Operating-system readings for the probes: a process's memory and its child processes.
//! Read by a different process from the one being measured.

#[derive(Debug, Clone, Copy)]
pub struct Mem {
    pub working_set: u64,
    pub peak_working_set: u64,
    pub private: u64,
}

#[cfg(windows)]
mod imp {
    use super::Mem;
    use std::ffi::c_void;

    #[repr(C)]
    struct Counters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[repr(C)]
    struct Entry {
        size: u32,
        usage: u32,
        pid: u32,
        heap: usize,
        module: u32,
        threads: u32,
        parent: u32,
        pri: i32,
        flags: u32,
        exe: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut c_void;
        fn CloseHandle(h: *mut c_void) -> i32;
        fn K32GetProcessMemoryInfo(h: *mut c_void, c: *mut Counters, cb: u32) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> *mut c_void;
        fn Process32FirstW(snap: *mut c_void, e: *mut Entry) -> i32;
        fn Process32NextW(snap: *mut c_void, e: *mut Entry) -> i32;
    }

    pub fn mem(pid: u32) -> Option<Mem> {
        // PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ
        let h = unsafe { OpenProcess(0x1000 | 0x0010, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut c: Counters = unsafe { std::mem::zeroed() };
        c.cb = std::mem::size_of::<Counters>() as u32;
        let ok = unsafe { K32GetProcessMemoryInfo(h, &mut c, c.cb) };
        unsafe { CloseHandle(h) };
        (ok != 0).then_some(Mem {
            working_set: c.working_set_size as u64,
            peak_working_set: c.peak_working_set_size as u64,
            private: c.private_usage as u64,
        })
    }

    /// Every live process as (pid, parent pid, executable name).
    pub fn processes() -> Vec<(u32, u32, String)> {
        let mut out = Vec::new();
        let snap = unsafe { CreateToolhelp32Snapshot(0x2, 0) };
        if snap.is_null() || snap as isize == -1 {
            return out;
        }
        let mut e: Entry = unsafe { std::mem::zeroed() };
        e.size = std::mem::size_of::<Entry>() as u32;
        let mut more = unsafe { Process32FirstW(snap, &mut e) };
        while more != 0 {
            let len = e.exe.iter().position(|c| *c == 0).unwrap_or(260);
            out.push((e.pid, e.parent, String::from_utf16_lossy(&e.exe[..len])));
            more = unsafe { Process32NextW(snap, &mut e) };
        }
        unsafe { CloseHandle(snap) };
        out
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Mem;

    fn field(status: &str, key: &str) -> u64 {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .map(|kb| kb * 1024)
            .unwrap_or(0)
    }

    pub fn mem(pid: u32) -> Option<Mem> {
        let s = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
        Some(Mem { working_set: field(&s, "VmRSS:"), peak_working_set: field(&s, "VmHWM:"), private: field(&s, "RssAnon:") })
    }

    pub fn processes() -> Vec<(u32, u32, String)> {
        let mut out = Vec::new();
        let Ok(rd) = std::fs::read_dir("/proc") else { return out };
        for ent in rd.flatten() {
            let Ok(pid) = ent.file_name().to_string_lossy().parse::<u32>() else { continue };
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else { continue };
            let (Some(a), Some(b)) = (stat.find('('), stat.rfind(')')) else { continue };
            let parent = stat[b + 1..].split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0);
            out.push((pid, parent, stat[a + 1..b].to_string()));
        }
        out
    }
}

pub use imp::{mem, processes};

/// Live descendants of `pid` as (pid, executable name).
pub fn descendants(pid: u32) -> Vec<(u32, String)> {
    let all = processes();
    let mut found: Vec<(u32, String)> = Vec::new();
    let mut frontier = vec![pid];
    while let Some(p) = frontier.pop() {
        for (c, parent, name) in &all {
            if *parent == p && *c != pid && !found.iter().any(|f| f.0 == *c) {
                found.push((*c, name.clone()));
                frontier.push(*c);
            }
        }
    }
    found
}

pub fn mb(bytes: u64) -> f64 {
    (bytes as f64 / 1048576.0 * 10.0).round() / 10.0
}
