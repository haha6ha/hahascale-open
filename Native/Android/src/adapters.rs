//! Android has `getifaddrs` since 7.0. The crates of this library link to it, so
//! this file gives them one on Android 5 and 6 as well.
use libc::*;
use std::{fs, mem, ptr};

type List = unsafe extern "C" fn(*mut *mut ifaddrs) -> c_int;
type Free = unsafe extern "C" fn(*mut ifaddrs);

unsafe fn system(name: &std::ffi::CStr) -> *mut c_void {
    // SAFETY: both names are valid. The handle of the C library stays open.
    unsafe {
        let libc = dlopen(c"libc.so".as_ptr(), RTLD_NOW);
        if libc.is_null() {
            return ptr::null_mut();
        }
        dlsym(libc, name.as_ptr())
    }
}

#[repr(C)]
union Address {
    v4: sockaddr_in,
    v6: sockaddr_in6,
}
#[repr(C)]
struct Entry {
    // First, so that a pointer to it is also a pointer to the entry.
    head: ifaddrs,
    name: [c_char; IFNAMSIZ],
    address: Address,
    mask: Address,
}
struct Found {
    name: [c_char; IFNAMSIZ],
    flags: c_uint,
    address: Address,
    mask: Address,
}
fn v4(addr: in_addr) -> Address {
    // SAFETY: zero is valid for a plain C struct.
    let mut v4: sockaddr_in = unsafe { mem::zeroed() };
    v4.sin_family = AF_INET as _;
    v4.sin_addr = addr;
    Address { v4 }
}
fn v6(bytes: [u8; 16]) -> Address {
    // SAFETY: zero is valid for a plain C struct.
    let mut v6: sockaddr_in6 = unsafe { mem::zeroed() };
    v6.sin6_family = AF_INET6 as _;
    v6.sin6_addr.s6_addr = bytes;
    Address { v6 }
}
unsafe fn flags(socket: c_int, name: &[c_char; IFNAMSIZ]) -> c_uint {
    // SAFETY: the request is a complete ifreq that carries a terminated name.
    unsafe {
        let mut request: ifreq = mem::zeroed();
        request.ifr_name = *name;
        if ioctl(socket, SIOCGIFFLAGS as _, &mut request) != 0 {
            return 0;
        }
        c_uint::from(request.ifr_ifru.ifru_flags as u16)
    }
}
unsafe fn collect(socket: c_int, found: &mut Vec<Found>) -> bool {
    // SAFETY: the kernel writes at most ifc_len bytes into the live array.
    unsafe {
        let mut requests: [ifreq; 64] = mem::zeroed();
        let mut list: ifconf = mem::zeroed();
        list.ifc_len = mem::size_of_val(&requests) as _;
        list.ifc_ifcu.ifcu_req = requests.as_mut_ptr();
        if ioctl(socket, SIOCGIFCONF as _, &mut list) != 0 {
            return false;
        }
        let count = list.ifc_len as usize / mem::size_of::<ifreq>();
        for request in requests.iter().take(count) {
            let address = ptr::from_ref(&request.ifr_ifru).cast::<sockaddr_in>().read_unaligned();
            let mut mask: ifreq = mem::zeroed();
            mask.ifr_name = request.ifr_name;
            if ioctl(socket, SIOCGIFNETMASK as _, &mut mask) != 0 {
                continue;
            }
            let mask = ptr::from_ref(&mask.ifr_ifru).cast::<sockaddr_in>().read_unaligned();
            found.push(Found {
                name: request.ifr_name,
                flags: flags(socket, &request.ifr_name),
                address: v4(address.sin_addr),
                mask: v4(mask.sin_addr),
            });
        }
        // address, index, prefix, scope, flags, name
        for line in fs::read_to_string("/proc/net/if_inet6").unwrap_or_default().lines() {
            let fields: Vec<_> = line.split_ascii_whitespace().collect();
            let [address, _, prefix, _, _, label] = fields[..] else {
                continue;
            };
            let (Ok(address), Ok(prefix)) =
                (u128::from_str_radix(address, 16), u32::from_str_radix(prefix, 16))
            else {
                continue;
            };
            if label.len() >= IFNAMSIZ || address == 0 {
                continue;
            }
            let mut name = [0; IFNAMSIZ];
            for (to, from) in name.iter_mut().zip(label.bytes()) {
                *to = from as c_char;
            }
            let mask = u128::MAX.checked_shl(128 - prefix.min(128)).unwrap_or(0);
            found.push(Found {
                name,
                flags: flags(socket, &name),
                address: v6(address.to_be_bytes()),
                mask: v6(mask.to_be_bytes()),
            });
        }
        true
    }
}

#[no_mangle]
unsafe extern "C" fn getifaddrs(out: *mut *mut ifaddrs) -> c_int {
    // SAFETY: the caller passes a valid pointer. Each entry is a live box whose
    // inner pointers refer to itself, until freeifaddrs takes it back.
    unsafe {
        let list = system(c"getifaddrs");
        if !list.is_null() {
            return mem::transmute::<*mut c_void, List>(list)(out);
        }
        let socket = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if socket < 0 {
            return -1;
        }
        let mut found = Vec::new();
        let ok = collect(socket, &mut found);
        close(socket);
        if !ok {
            return -1;
        }
        let mut next: *mut ifaddrs = ptr::null_mut();
        for one in found {
            let entry = Box::into_raw(Box::new(Entry {
                head: mem::zeroed(),
                name: one.name,
                address: one.address,
                mask: one.mask,
            }));
            (*entry).head.ifa_next = next;
            (*entry).head.ifa_name = (&raw mut (*entry).name).cast();
            // No broadcast address is given, so do not announce one.
            (*entry).head.ifa_flags = one.flags & !(IFF_BROADCAST as c_uint);
            (*entry).head.ifa_addr = (&raw mut (*entry).address).cast();
            (*entry).head.ifa_netmask = (&raw mut (*entry).mask).cast();
            next = entry.cast();
        }
        *out = next;
        0
    }
}
#[no_mangle]
unsafe extern "C" fn freeifaddrs(mut list: *mut ifaddrs) {
    // SAFETY: the list came from the function above, on the same system.
    unsafe {
        let free = system(c"freeifaddrs");
        if !free.is_null() {
            return mem::transmute::<*mut c_void, Free>(free)(list);
        }
        while !list.is_null() {
            let entry = Box::from_raw(list.cast::<Entry>());
            list = entry.head.ifa_next;
        }
    }
}
