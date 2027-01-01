//! Makes a program read the moved clock without stopping it.
//!
//! Programs rarely ask the kernel for the time. They call a function in the
//! vDSO, a small library the kernel maps into every process, and that is why
//! preloaded libraries miss Go programs and static binaries. Right after each
//! exec, before the program runs, unwait maps one page of its own next to it and
//! points the vDSO's symbol table there. Our functions call the real ones and
//! add an offset, so reading the clock costs a few nanoseconds more and no trap.

use std::io;

use crate::sys::{self, Pid};

std::arch::global_asm!(
    r#"
    .pushsection .text.unwait_blob, "ax", @progbits
    .balign 16
    .globl unwait_blob_start, unwait_blob_end
    .globl unwait_blob_clock_gettime, unwait_blob_gettimeofday, unwait_blob_time
    .globl unwait_blob_syscall
unwait_blob_start:
1:  .quad 0                     # offset in nanoseconds
2:  .quad 0                     # real clock_gettime
3:  .quad 0                     # real gettimeofday

    .balign 16
unwait_blob_clock_gettime:
    endbr64
    push rdi
    push rsi
    sub rsp, 8
    call qword ptr [rip + 2b]
    add rsp, 8
    pop rsi
    pop rdi
    test eax, eax
    jnz 9f
    cmp edi, 31
    ja 9f
    mov ecx, {moved}
    bt ecx, edi
    jnc 8f
    imul rax, qword ptr [rsi], 1000000000
    add rax, qword ptr [rsi + 8]
    add rax, qword ptr [rip + 1b]
    xor edx, edx
    mov ecx, 1000000000
    div rcx
    mov qword ptr [rsi], rax
    mov qword ptr [rsi + 8], rdx
8:  xor eax, eax
9:  ret

    .balign 16
unwait_blob_gettimeofday:
    endbr64
    push rdi
    call qword ptr [rip + 3b]
    pop rdi
    test eax, eax
    jnz 9f
    test rdi, rdi
    jz 9f
    mov rax, qword ptr [rip + 1b]
    cqo
    mov ecx, 1000
    idiv rcx
    imul rcx, qword ptr [rdi], 1000000
    add rax, rcx
    add rax, qword ptr [rdi + 8]
    xor edx, edx
    mov ecx, 1000000
    div rcx
    mov qword ptr [rdi], rax
    mov qword ptr [rdi + 8], rdx
    xor eax, eax
9:  ret

    .balign 16
unwait_blob_time:
    endbr64
    push rdi
    sub rsp, 16
    mov edi, 5                  # CLOCK_REALTIME_COARSE, as the real one uses
    mov rsi, rsp
    call qword ptr [rip + 2b]
    imul rax, qword ptr [rsp], 1000000000
    add rax, qword ptr [rsp + 8]
    add rax, qword ptr [rip + 1b]
    add rsp, 16
    pop rdi
    xor edx, edx
    mov ecx, 1000000000
    div rcx
    test rdi, rdi
    jz 9f
    mov qword ptr [rdi], rax
9:  ret

    .balign 16
unwait_blob_syscall:
    syscall
    int3
unwait_blob_end:
    .popsection
"#,
    moved = const crate::filter::MOVED_CLOCKS,
);

extern "C" {
    static unwait_blob_start: u8;
    static unwait_blob_end: u8;
    static unwait_blob_clock_gettime: u8;
    static unwait_blob_gettimeofday: u8;
    static unwait_blob_time: u8;
    static unwait_blob_syscall: u8;
}

const PAGE: u64 = 4096;
/// Small buffers for system call arguments, one per thread, after the code.
pub const SLOT_SIZE: u64 = 32;
pub const SLOTS: usize = 4096;
pub const MAP_SIZE: u64 = PAGE + SLOT_SIZE * SLOTS as u64;

/// Where things are in the page of a process. The layout is the same for all.
#[derive(Clone, Copy, Debug, Default)]
pub struct Page {
    pub base: u64,
    /// Address range of the vDSO, whose own system calls must see real time.
    pub vdso: (u64, u64),
}

impl Page {
    pub fn syscall_insn(&self) -> u64 {
        self.base + offset_of(unsafe { &unwait_blob_syscall })
    }

    pub fn slot(&self, n: usize) -> u64 {
        self.base + PAGE + n as u64 * SLOT_SIZE
    }

    pub fn in_vdso(&self, ip: u64) -> bool {
        ip >= self.vdso.0 && ip < self.vdso.1
    }

    pub fn set_offset(&self, pid: Pid, offset: i64) -> io::Result<()> {
        sys::poke_mem(pid, self.base, &offset.to_ne_bytes())
    }
}

fn offset_of(symbol: &u8) -> u64 {
    symbol as *const u8 as u64 - unsafe { &unwait_blob_start as *const u8 as u64 }
}

fn blob() -> Vec<u8> {
    unsafe {
        let start = &unwait_blob_start as *const u8;
        let len = offset_of(&unwait_blob_end) as usize;
        std::slice::from_raw_parts(start, len).to_vec()
    }
}

/// Fill the freshly mapped page at `base` and point the vDSO of `pid` at it.
pub fn redirect(pid: Pid, base: u64, offset: i64) -> io::Result<Page> {
    let mut page = Page { base, vdso: (0, 0) };
    let mut code = blob();
    code[..8].copy_from_slice(&offset.to_ne_bytes());

    let Some(vdso) = vdso_address(pid)? else {
        // No vDSO: every clock read is a system call, which the filter catches.
        sys::poke_mem(pid, base, &code)?;
        return Ok(page);
    };
    let image = read_vdso(pid, vdso)?;
    page.vdso = (vdso, vdso + image.len() as u64);

    let symbols = symbols(&image).ok_or(io::ErrorKind::InvalidData)?;
    let real = |name: &str| symbols.iter().find(|s| s.name == name).map(|s| s.value);
    let clock_gettime = real("__vdso_clock_gettime").ok_or(io::ErrorKind::InvalidData)?;
    let gettimeofday = real("__vdso_gettimeofday");
    code[8..16].copy_from_slice(&(vdso + clock_gettime).to_ne_bytes());
    code[16..24].copy_from_slice(&(vdso + gettimeofday.unwrap_or(0)).to_ne_bytes());
    sys::poke_mem(pid, base, &code)?;

    for symbol in &symbols {
        let target = match symbol.name.trim_start_matches("__vdso_") {
            "clock_gettime" => unsafe { &unwait_blob_clock_gettime },
            "gettimeofday" => unsafe { &unwait_blob_gettimeofday },
            "time" => unsafe { &unwait_blob_time },
            _ => continue,
        };
        let value = (base + offset_of(target)).wrapping_sub(vdso);
        sys::poke_mem(pid, vdso + symbol.value_at, &value.to_ne_bytes())?;
    }
    Ok(page)
}

/// Find our page in a process that got it from its parent.
pub fn find(pid: Pid) -> Option<Page> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).ok()?;
    let mut page = Page::default();
    for line in maps.lines() {
        let mut words = line.split_whitespace();
        let (from, to) = words.next()?.split_once('-')?;
        let range = (u64::from_str_radix(from, 16).ok()?, u64::from_str_radix(to, 16).ok()?);
        let access = words.next()?;
        match words.nth(3) {
            Some("[vdso]") => page.vdso = range,
            None if access == "r-xp" && range.1 - range.0 == MAP_SIZE => page.base = range.0,
            _ => {}
        }
    }
    (page.base != 0).then_some(page)
}

fn vdso_address(pid: Pid) -> io::Result<Option<u64>> {
    const AT_SYSINFO_EHDR: u64 = 33;
    let auxv = std::fs::read(format!("/proc/{pid}/auxv"))?;
    Ok(auxv.chunks_exact(16).find(|e| word(e, 0) == Some(AT_SYSINFO_EHDR)).and_then(|e| word(e, 8)).filter(|&a| a != 0))
}

/// The vDSO is a whole number of pages. Its section headers come last, so they
/// tell where it ends.
fn read_vdso(pid: Pid, addr: u64) -> io::Result<Vec<u8>> {
    let mut image = vec![0; PAGE as usize];
    sys::read_mem(pid, addr, &mut image)?;
    let end = word(&image, 40).unwrap_or(0) + half(&image, 58).unwrap_or(0) * half(&image, 60).unwrap_or(0);
    let size = end.clamp(1, 1 << 20).next_multiple_of(PAGE);
    image.resize(size as usize, 0);
    sys::read_mem(pid, addr, &mut image)?;
    Ok(image)
}

struct Symbol {
    name: String,
    value: u64,
    /// Where `value` is stored, relative to the start of the image.
    value_at: u64,
}

fn word(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_ne_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn half(b: &[u8], at: usize) -> Option<u64> {
    Some(u16::from_ne_bytes(b.get(at..at + 2)?.try_into().ok()?) as u64)
}

/// The functions in an ELF image's dynamic symbol table.
fn symbols(image: &[u8]) -> Option<Vec<Symbol>> {
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const DT_STRTAB: u64 = 5;
    const DT_SYMTAB: u64 = 6;
    if image.get(..5)? != b"\x7fELF\x02" {
        return None;
    }
    let (phoff, phnum) = (word(image, 32)? as usize, half(image, 56)? as usize);
    let (mut bias, mut dynamic) = (None, None);
    for i in 0..phnum {
        let ph = image.get(phoff + i * 56..phoff + (i + 1) * 56)?;
        match u32::from_ne_bytes(ph[..4].try_into().ok()?) {
            PT_LOAD if bias.is_none() => bias = Some(word(ph, 16)?.wrapping_sub(word(ph, 8)?)),
            PT_DYNAMIC => dynamic = Some(word(ph, 8)? as usize),
            _ => {}
        }
    }
    // unwait assumes the image is linked at 0, as every x86-64 kernel does.
    if bias? != 0 {
        return None;
    }
    let (mut strtab, mut symtab) = (None, None);
    for entry in image.get(dynamic?..)?.chunks_exact(16) {
        match word(entry, 0)? {
            0 => break,
            DT_STRTAB => strtab = Some(word(entry, 8)? as usize),
            DT_SYMTAB => symtab = Some(word(entry, 8)? as usize),
            _ => {}
        }
    }
    let (strtab, symtab) = (strtab?, symtab?);
    // Linkers put the strings right behind the symbols.
    let table = image.get(symtab..strtab)?;
    let mut out = vec![];
    for (i, sym) in table.chunks_exact(24).enumerate() {
        let name_at = strtab + u32::from_ne_bytes(sym[..4].try_into().ok()?) as usize;
        let name: Vec<u8> = image.get(name_at..)?.iter().copied().take_while(|&b| b != 0).collect();
        let defined_function = sym[4] & 15 == 2 && half(sym, 6)? != 0;
        if defined_function {
            out.push(Symbol {
                name: String::from_utf8(name).ok()?,
                value: word(sym, 8)?,
                value_at: (symtab + i * 24 + 8) as u64,
            });
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_clock_in_this_machines_vdso() {
        let pid = std::process::id() as Pid;
        let addr = vdso_address(pid).unwrap().expect("no vDSO on this machine");
        let names: Vec<String> = symbols(&read_vdso(pid, addr).unwrap()).unwrap().into_iter().map(|s| s.name).collect();
        for name in ["__vdso_clock_gettime", "__vdso_gettimeofday", "__vdso_time"] {
            assert!(names.iter().any(|n| n == name), "{name} not in {names:?}");
        }
    }

    #[test]
    fn rejects_what_is_not_elf() {
        assert!(symbols(b"").is_none());
        assert!(symbols(&[0; 4096]).is_none());
    }

    #[test]
    fn code_fits_in_its_page() {
        assert!(blob().len() < PAGE as usize);
    }

    /// Run the blob inside the test itself, with an offset, for every function.
    #[test]
    fn moved_clock_functions_add_the_offset() {
        unsafe {
            let map = libc::mmap(
                std::ptr::null_mut(),
                PAGE as usize,
                libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            );
            assert_ne!(map, libc::MAP_FAILED);
            let base = map as u64;
            let offset = 3_600 * sys::NS + 999_999_999;
            let mut code = blob();
            code[..8].copy_from_slice(&offset.to_ne_bytes());
            code[8..16].copy_from_slice(&(libc::clock_gettime as *const () as u64).to_ne_bytes());
            code[16..24].copy_from_slice(&(libc::gettimeofday as *const () as u64).to_ne_bytes());
            std::ptr::copy_nonoverlapping(code.as_ptr(), map as *mut u8, code.len());

            type Gettime = extern "C" fn(i32, *mut libc::timespec) -> i32;
            type Gettimeofday = extern "C" fn(*mut libc::timeval, *mut libc::c_void) -> i32;
            type Time = extern "C" fn(*mut i64) -> i64;
            let gettime: Gettime = std::mem::transmute(base + offset_of(&unwait_blob_clock_gettime));
            let timeofday: Gettimeofday = std::mem::transmute(base + offset_of(&unwait_blob_gettimeofday));
            let time: Time = std::mem::transmute(base + offset_of(&unwait_blob_time));

            let near =
                |got: i64, want: i64, slack: i64| assert!((got - want).abs() < slack, "{got} is not near {want}");
            let mut ts: libc::timespec = std::mem::zeroed();
            for id in [libc::CLOCK_REALTIME, libc::CLOCK_MONOTONIC, libc::CLOCK_BOOTTIME] {
                assert_eq!(gettime(id, &mut ts), 0);
                assert!((0..sys::NS).contains(&ts.tv_nsec));
                near(ts.tv_sec * sys::NS + ts.tv_nsec, sys::clock(id) + offset, sys::NS / 10);
            }
            let cpu = libc::CLOCK_PROCESS_CPUTIME_ID;
            assert_eq!(gettime(cpu, &mut ts), 0);
            near(ts.tv_sec * sys::NS + ts.tv_nsec, sys::clock(cpu), sys::NS / 10);
            assert_ne!(gettime(99, &mut ts), 0);

            let real = sys::clock(libc::CLOCK_REALTIME);
            let mut tv: libc::timeval = std::mem::zeroed();
            assert_eq!(timeofday(&mut tv, std::ptr::null_mut()), 0);
            near(tv.tv_sec * 1_000_000 + tv.tv_usec, (real + offset) / 1000, 100_000);
            let mut stored = 0;
            let returned = time(&mut stored);
            assert_eq!(returned, stored);
            near(returned, (real + offset) / sys::NS, 2);
            assert!(time(std::ptr::null_mut()) >= returned);
        }
    }
}
