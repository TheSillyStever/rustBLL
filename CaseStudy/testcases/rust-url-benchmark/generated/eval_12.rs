#![no_std]
#![no_main]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::mem::size_of;
use core::ptr::{addr_of, addr_of_mut, null_mut, read_volatile, write_volatile};

#[link(name = "kernel32", kind = "raw-dylib")]
extern "system" {
    fn ExitProcess(code: u32) -> !;
    #[allow(dead_code)] // Used by the dynamic fixture.
    fn GetEnvironmentVariableA(name: *const u8, buffer: *mut u8, capacity: u32) -> u32;
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut u8;
    fn HeapFree(heap: *mut c_void, flags: u32, allocation: *mut u8) -> i32;
}

struct ProcessHeap;

unsafe impl GlobalAlloc for ProcessHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // HeapAlloc is 16-byte aligned on Win64. Store the base for larger alignments.
        let alignment = layout.align();
        let heap = GetProcessHeap();
        if alignment <= 16 {
            return HeapAlloc(heap, 0, layout.size());
        }
        let Some(bytes) = layout.size().checked_add(alignment + size_of::<usize>() - 1) else {
            return null_mut();
        };
        let base = HeapAlloc(heap, 0, bytes);
        if base.is_null() {
            return base;
        }
        let offset = (base as usize + size_of::<usize>()).wrapping_neg() & (alignment - 1);
        let aligned = base.add(size_of::<usize>() + offset);
        aligned.cast::<*mut u8>().sub(1).write(base);
        aligned
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let base = if layout.align() <= 16 {
            ptr
        } else {
            ptr.cast::<*mut u8>().sub(1).read()
        };
        HeapFree(GetProcessHeap(), 0, base);
    }
}

#[global_allocator]
static ALLOCATOR: ProcessHeap = ProcessHeap;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { ExitProcess(101) }
}

static mut OBSERVED: u64 = 0;

#[inline(always)]
unsafe fn record(tag: u64, digest: u64) {
    let prior = read_volatile(addr_of!(OBSERVED));
    write_volatile(addr_of_mut!(OBSERVED), prior.rotate_left(5) ^ digest ^ tag);
}

#[inline(always)]
unsafe fn digest_bytes(ptr: *const u8, len: usize) -> u64 {
    let mut digest = 0u64;
    for index in 0..len {
        digest = digest.wrapping_mul(131) ^ u64::from(read_volatile(ptr.add(index)));
    }
    digest
}

struct MockRequest {
    url: *const u8,
    bytes: usize,
}

impl MockRequest {
    fn build(url: *const u8, bytes: usize) -> Self {
        Self { url, bytes }
    }

    unsafe fn send(self) {
        record(0x11, digest_bytes(self.url, self.bytes));
    }
}

/// UTF-8 URL. The sender only consumes the bytes and updates an in-process digest.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn fixture_http(url: *const u8, bytes: usize) {
    MockRequest::build(url, bytes).send();
}

/// Three UTF-8 slices. Scheme excludes the colon and slashes. Path starts with '/'.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn fixture_parts(
    scheme: *const u8,
    scheme_bytes: usize,
    host: *const u8,
    host_bytes: usize,
    path: *const u8,
    path_bytes: usize,
) {
    let digest = digest_bytes(scheme, scheme_bytes).rotate_left(11)
        ^ digest_bytes(host, host_bytes).rotate_left(23)
        ^ digest_bytes(path, path_bytes);
    record(0x22, digest);
}

/// UTF-16LE URL with a trailing NUL. The length excludes that NUL.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn fixture_wide(url: *const u16, units: usize) {
    let mut digest = 0u64;
    for index in 0..units {
        digest = digest.wrapping_mul(131) ^ u64::from(read_volatile(url.add(index)));
    }
    record(0x33 ^ u64::from(read_volatile(url.add(units))), digest);
}

/// UTF-8 log value. Uses the same digest machinery as the HTTP mock.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn fixture_log(text: *const u8, bytes: usize) {
    record(0x44, digest_bytes(text, bytes));
}

#[no_mangle]
pub unsafe extern "system" fn fixture_entry() -> ! {
    run_fixture();
    ExitProcess(0)
}

// These routines supply compiler-generated memory intrinsics without a CRT.
#[no_mangle]
unsafe extern "C" fn memcpy(dst: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    for index in 0..len {
        write_volatile(dst.add(index), read_volatile(src.add(index)));
    }
    dst
}

#[no_mangle]
unsafe extern "C" fn memmove(dst: *mut u8, src: *const u8, len: usize) -> *mut u8 {
    if (dst as usize) <= (src as usize) {
        return memcpy(dst, src, len);
    }
    for index in (0..len).rev() {
        write_volatile(dst.add(index), read_volatile(src.add(index)));
    }
    dst
}

#[no_mangle]
unsafe extern "C" fn memset(dst: *mut u8, byte: i32, len: usize) -> *mut u8 {
    for index in 0..len {
        write_volatile(dst.add(index), byte as u8);
    }
    dst
}

const PREFIX_LEN: usize = 26;
const MAX_SUFFIX: usize = 47;
static PREFIX: [u8; PREFIX_LEN] = *b"/routing/instances/by-key/";

#[inline(never)]
unsafe fn route_from_arg(suffix: &[u8]) {
    let mut path = [0u8; PREFIX_LEN + MAX_SUFFIX];
    for (index, slot) in path[..PREFIX_LEN].iter_mut().enumerate() {
        *slot = read_volatile(PREFIX.as_ptr().add(index));
    }
    let path = &mut path[..PREFIX_LEN + suffix.len()];
    path[PREFIX_LEN..].copy_from_slice(suffix);
    fixture_parts(
        "https".as_ptr(), "https".len(),
        "spruce-span.invalid".as_ptr(), "spruce-span.invalid".len(),
        path.as_ptr(), path.len(),
    );
}

unsafe fn run_fixture() {
    let mut suffix = [0u8; MAX_SUFFIX + 1];
    let count = GetEnvironmentVariableA(
        b"FIXTURE_ROUTE\0".as_ptr(), suffix.as_mut_ptr(), suffix.len() as u32,
    ) as usize;
    if count == 0 || count >= suffix.len() {
        ExitProcess(2);
    }
    let suffix = &suffix[..count];
    if !suffix.iter().all(|&b| b.is_ascii_alphanumeric() || b"-._~".contains(&b)) {
        ExitProcess(2);
    }
    route_from_arg(suffix);
}
