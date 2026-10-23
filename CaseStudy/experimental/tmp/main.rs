// this code (slop) was partly generated with RustRovers suggestions
// wanted to see how its displayed in ida
#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::hint::black_box;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

// CRT stubs required when linking with /nodefaultlib
#[no_mangle]
pub static _fltused: i32 = 0;
#[no_mangle]
pub unsafe extern "C" fn __CxxFrameHandler3() -> i32 {
    0
}
#[no_mangle]
pub unsafe extern "C" fn memset(dest: *mut u8, c: i32, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        core::ptr::write_volatile(dest.add(i), c as u8);
        i += 1;
    }
    dest
}
#[no_mangle]
pub unsafe extern "C" fn memcpy(dest: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    let mut i = 0;
    while i < n {
        core::ptr::write_volatile(dest.add(i), core::ptr::read_volatile(src.add(i)));
        i += 1;
    }
    dest
}
#[no_mangle]
pub unsafe extern "C" fn memcmp(s1: *const u8, s2: *const u8, n: usize) -> i32 {
    let mut i = 0;
    while i < n {
        let a = core::ptr::read_volatile(s1.add(i));
        let b = core::ptr::read_volatile(s2.add(i));
        if a != b {
            return (a as i32) - (b as i32);
        }
        i += 1;
    }
    0
}


///////////////////////////////////


#[no_mangle]
#[inline(never)]
pub fn fatty(s: &str) -> usize {
    let b = s.as_bytes();
    let mut sum = 0usize;
    let mut i = 0;
    while i < b.len() {
        sum = sum.wrapping_add(b[i] as usize);
        i += 1;
    }
    sum
}

// Option<&str> vs Option<u16>
#[no_mangle]
#[inline(never)]
pub fn niche_option_str(opt: Option<&'static str>) -> usize {
    match opt {
        Some(s) => s.len(),
        None => 0,
    }
}

#[no_mangle]
#[inline(never)]
pub fn tagged_option_u16(opt: Option<u16>) -> u32 {
    match opt {
        Some(val) => (val as u32).wrapping_add(10),
        None => 0,
    }
}


// if <= 8 byte shall be in RAX, otherwise pointer to stack....
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SmallPoint {
    pub x: u32,
    pub y: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct LargeRecord {
    pub a: u64,
    pub b: u64,
    pub c: u64,
}

#[no_mangle]
#[inline(never)]
pub fn make_sskibidi(x: u32, y: u32) -> SmallPoint {
    SmallPoint { x, y }
}

#[no_mangle]
#[inline(never)]
pub fn make_lskibidi(a: u64, b: u64, c: u64) -> LargeRecord {
    LargeRecord { a, b, c }
}

//
#[no_mangle]
#[inline(never)]
pub fn get_skibidi() -> &'static str {
    "tungtung"
}

#[no_mangle]
#[inline(never)]
pub fn get_obfskibidi(out_buf: &mut [u8; 32]) -> usize {
    obfstr::obfstr! {
        let sec = "triple t";
    }
    let b = sec.as_bytes();
    let len = b.len();
    let mut i = 0;
    while i < len && i < out_buf.len() {
        out_buf[i] = b[i];
        i += 1;
    }
    len
}

#[no_mangle]
pub extern "C" fn main_entry() -> i32 {
    let s = black_box("enrique");
    let v1 = fatty(s);
    let v2 = niche_option_str(Some("123"));
    let v3 = tagged_option_u16(Some(0x42));
    let sp = make_sskibidi(v1 as u32, v2 as u32);
    let lr = make_lskibidi(v1 as u64, v2 as u64, v3 as u64);
    let s_plain = get_skibidi();
    let v4 = get_obfskibidi(&mut [0u8; 32]);

    black_box((v1 ^ v2 ^ (v3 as usize) ^ (v4 as usize) ^ (sp.x as usize) ^ (sp.y as usize) ^ (lr.a as usize) ^ (s_plain.len())) as i32)
}
