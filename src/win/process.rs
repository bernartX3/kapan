//! Süreçleri ve bağlantılarını okur, istenirse sonlandırır.

use super::{Handle, from_wide};
use crate::model::{Conn, Proc, ProcRef};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use windows::Win32::Foundation::{FILETIME, HANDLE, UNICODE_STRING, WAIT_OBJECT_0};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Diagnostics::ToolHelp::*;
use windows::Win32::System::Threading::*;
use windows::core::{BOOL, PWSTR};

windows::core::link!("ntdll.dll" "system" fn NtQueryInformationProcess(process: HANDLE, class: u32, info: *mut core::ffi::c_void, len: u32, ret: *mut u32) -> i32);

const PROCESS_COMMAND_LINE: u32 = 60;

fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> io::Result<Handle> {
    Ok(Handle(unsafe { OpenProcess(access, false, pid) }?))
}

fn image_path(h: &Handle) -> Option<String> {
    let mut buf = vec![0u16; 32768];
    let mut len = buf.len() as u32;
    unsafe { QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }.ok()?;
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

fn started(h: &Handle) -> u64 {
    let (mut c, mut e, mut k, mut u) = <(FILETIME, FILETIME, FILETIME, FILETIME)>::default();
    match unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) } {
        Ok(()) => (c.dwHighDateTime as u64) << 32 | c.dwLowDateTime as u64,
        Err(_) => 0,
    }
}

fn command_line(h: &Handle) -> Option<String> {
    let mut len = 0u32;
    unsafe { NtQueryInformationProcess(h.0, PROCESS_COMMAND_LINE, std::ptr::null_mut(), 0, &mut len) };
    if len == 0 || len > 1 << 20 {
        return None;
    }
    // UNICODE_STRING 8 bayt hizalama ister.
    let mut buf = vec![0u64; (len as usize).div_ceil(8)];
    let size = (buf.len() * 8) as u32;
    let ok = unsafe { NtQueryInformationProcess(h.0, PROCESS_COMMAND_LINE, buf.as_mut_ptr().cast(), size, &mut len) };
    if ok < 0 {
        return None;
    }
    let s = unsafe { &*(buf.as_ptr() as *const UNICODE_STRING) };
    if s.Buffer.is_null() {
        return None;
    }
    let units = unsafe { std::slice::from_raw_parts(s.Buffer.0, s.Length as usize / 2) };
    Some(String::from_utf16_lossy(units))
}

/// Tek bir sürecin bilgisi; erişim yoksa `None`.
pub fn one(pid: u32) -> Option<Proc> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
    let path = image_path(&h)?;
    let name = crate::cmdline::base_name(&path).to_string();
    Some(Proc { pid, ppid: 0, name, cmdline: command_line(&h), started: started(&h), path: Some(path) })
}

pub fn list() -> io::Result<Vec<Proc>> {
    let snap = Handle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }?);
    let mut e = PROCESSENTRY32W { dwSize: size_of::<PROCESSENTRY32W>() as u32, ..Default::default() };
    let mut out = Vec::new();
    let mut more = unsafe { Process32FirstW(snap.0, &mut e) }.is_ok();
    while more {
        let mut p = Proc {
            pid: e.th32ProcessID,
            ppid: e.th32ParentProcessID,
            name: from_wide(&e.szExeFile),
            ..Default::default()
        };
        if p.pid > 4
            && let Ok(h) = open(p.pid, PROCESS_QUERY_LIMITED_INFORMATION)
        {
            p.path = image_path(&h);
            p.cmdline = command_line(&h);
            p.started = started(&h);
        }
        out.push(p);
        more = unsafe { Process32NextW(snap.0, &mut e) }.is_ok();
    }
    Ok(out)
}

fn tcp_table(family: u32) -> Vec<u32> {
    let mut len = 0u32;
    for _ in 0..5 {
        // Tablo iki çağrı arasında büyüyebilir; biraz fazla yer ayırıp yeniden dene.
        let mut buf = vec![0u32; (len as usize).div_ceil(4) + 256];
        len = (buf.len() * 4) as u32;
        let e = unsafe {
            GetExtendedTcpTable(Some(buf.as_mut_ptr().cast()), &mut len, false, family, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if e == 0 {
            return buf;
        }
    }
    vec![0]
}

/// Yalnızca kurulmuş ya da kurulmaya çalışılan bağlantılar.
pub fn connections() -> Vec<Conn> {
    const SYN_SENT: u32 = 3;
    const ESTABLISHED: u32 = 5;
    let mut out = Vec::new();
    let mut push = |pid: u32, state: u32, remote: IpAddr, port: u32| {
        if state == SYN_SENT || state == ESTABLISHED {
            out.push(Conn { pid, remote, port: u16::from_be(port as u16), established: state == ESTABLISHED });
        }
    };
    let t = tcp_table(AF_INET.0 as u32);
    let table = t.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
    for i in 0..t[0] as usize {
        let r = unsafe { std::ptr::addr_of!((*table).table).cast::<MIB_TCPROW_OWNER_PID>().add(i).read_unaligned() };
        push(r.dwOwningPid, r.dwState, Ipv4Addr::from(r.dwRemoteAddr.to_ne_bytes()).into(), r.dwRemotePort);
    }
    let t = tcp_table(AF_INET6.0 as u32);
    let table = t.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
    for i in 0..t[0] as usize {
        let r = unsafe { std::ptr::addr_of!((*table).table).cast::<MIB_TCP6ROW_OWNER_PID>().add(i).read_unaligned() };
        push(r.dwOwningPid, r.dwState, Ipv6Addr::from(r.ucRemoteAddr).into(), r.dwRemotePort);
    }
    out
}

/// Süreci sonlandırır. PID artık başka bir sürece aitse hiçbir şey yapmaz.
pub fn terminate(p: &ProcRef) -> io::Result<()> {
    if p.pid <= 4 || p.pid == std::process::id() {
        return Err(io::Error::other("korunan süreç"));
    }
    let access = PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let h = match open(p.pid, access) {
        Ok(h) => h,
        // ERROR_INVALID_PARAMETER: süreç zaten kapanmış.
        Err(_)
            if open(p.pid, PROCESS_QUERY_LIMITED_INFORMATION)
                .is_err_and(|e| e.raw_os_error() == Some(87) || e.raw_os_error() == Some(0x80070057u32 as i32)) =>
        {
            return Ok(());
        }
        Err(e) => return Err(e),
    };
    if started(&h) != p.started {
        return Ok(());
    }
    let mut critical = BOOL(0);
    unsafe { IsProcessCritical(h.0, &mut critical) }?;
    if critical.as_bool() {
        // Sonlandırmak bilgisayarı mavi ekrana düşürür.
        return Err(io::Error::other("Windows için kritik süreç"));
    }
    unsafe { TerminateProcess(h.0, 1) }?;
    if unsafe { WaitForSingleObject(h.0, 5000) } != WAIT_OBJECT_0 {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(())
}
