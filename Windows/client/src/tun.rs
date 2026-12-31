//! The temporary Wintun adapter with its address, routes and DNS servers.
//! Runs only inside the elevated helper.
use crate::{
    adapter::Setup,
    nrpt,
    sys::{bad, is_link, last, sha256, wide},
};
use hahascale_runtime::subnet::Net;
use std::{
    ffi::c_void,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs},
    os::windows::io::AsRawHandle,
    path::{Path, PathBuf},
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering::Relaxed},
        Arc,
    },
    thread::{sleep, JoinHandle},
    time::Duration,
};
use windows_sys::{
    core::GUID,
    Wdk::System::SystemServices::RtlGetVersion,
    Win32::{
        Foundation::*,
        NetworkManagement::{IpHelper::*, Ndis::NET_LUID_LH},
        Networking::WinSock::*,
        Security::WinTrust::*,
        Storage::FileSystem::GetDriveTypeW,
        System::{LibraryLoader::*, SystemInformation::OSVERSIONINFOW, Threading::*},
    },
};

const CONTROLLER: (&str, u16) = (crate::store::CONNECT, 443);
const KNOWN: Ipv4Addr = Ipv4Addr::new(47, 103, 102, 223);
pub const DLL: &str = "wintun.dll";
const DLL_HASH: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
const DAD_PREFERRED: i32 = 4;
/// A network that this computer is in itself stays first.
const FAR: u32 = 5000;

pub fn conflict() -> io::Error {
    io::ErrorKind::AddrInUse.into()
}
fn other(text: &str) -> io::Error {
    io::Error::other(text)
}
fn check(code: u32) -> io::Result<()> {
    if code == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(code as i32)) }
}
/// The build number of Windows 10 and later, otherwise 0.
pub fn windows_build() -> u32 {
    let mut v = OSVERSIONINFOW { dwOSVersionInfoSize: size_of::<OSVERSIONINFOW>() as u32, ..Default::default() };
    // SAFETY: the structure is writable and names its size.
    unsafe { RtlGetVersion(&mut v) };
    if v.dwMajorVersion >= 10 { v.dwBuildNumber } else { 0 }
}
/// Earlier versions cannot set DNS servers for one adapter.
pub fn exit_supported() -> bool {
    windows_build() >= 19041
}

/// An address range. IPv4 fills the upper 32 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Prefix {
    v6: bool,
    net: u128,
    len: u8,
}
fn bits(ip: IpAddr) -> (bool, u128) {
    match ip {
        IpAddr::V4(v) => (false, (u32::from(v) as u128) << 96),
        IpAddr::V6(v) => (true, v.into()),
    }
}
impl Prefix {
    pub fn new(ip: impl Into<IpAddr>, len: u8) -> Prefix {
        let (v6, net) = bits(ip.into());
        Prefix { v6, net: net & Self::mask(len), len }
    }
    fn mask(len: u8) -> u128 {
        if len == 0 { 0 } else { u128::MAX << (128 - len.min(128)) }
    }
    pub fn holds(&self, ip: impl Into<IpAddr>) -> bool {
        let (v6, net) = bits(ip.into());
        self.v6 == v6 && net & Self::mask(self.len) == self.net
    }
    fn covers(&self, other: &Prefix) -> bool {
        self.v6 == other.v6 && self.len <= other.len && other.net & Self::mask(self.len) == self.net
    }
    fn overlaps(&self, other: &Prefix) -> bool {
        self.covers(other) || other.covers(self)
    }
    fn halves(&self) -> [Prefix; 2] {
        let len = self.len + 1;
        [Prefix { len, ..*self }, Prefix { len, net: self.net | 1 << (128 - len), ..*self }]
    }
    fn full(&self) -> bool {
        self.len == if self.v6 { 128 } else { 32 }
    }
    fn socket(&self) -> SOCKADDR_INET {
        inet(if self.v6 { Ipv6Addr::from(self.net).into() } else { Ipv4Addr::from((self.net >> 96) as u32).into() })
    }
}
fn inet(ip: IpAddr) -> SOCKADDR_INET {
    let mut out = SOCKADDR_INET::default();
    match ip {
        IpAddr::V4(v) => {
            out.Ipv4.sin_family = AF_INET;
            out.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v.octets());
        }
        IpAddr::V6(v) => {
            out.Ipv6.sin6_family = AF_INET6;
            out.Ipv6.sin6_addr.u.Byte = v.octets();
        }
    }
    out
}
fn mesh4() -> Prefix {
    Prefix::new(Ipv4Addr::new(10, 203, 0, 0), 16)
}
fn mesh6() -> Prefix {
    Prefix::new(hahascale_core::mesh_ipv6(0), 112)
}

pub fn mesh_available(existing: &[Prefix]) -> bool {
    !existing.iter().any(|p| p.len >= 2 && p.overlaps(&mesh4()))
}
fn split(p: Prefix, existing: &[Prefix], floor: u8, bypass: &[IpAddr], out: &mut Vec<Prefix>) {
    // A more specific route of another adapter keeps its traffic.
    if existing.iter().any(|x| x.len > floor && x.covers(&p)) {
        return;
    }
    if !bypass.iter().any(|ip| p.holds(*ip)) {
        out.push(p);
    } else if !p.full() {
        for half in p.halves() {
            split(half, existing, floor, bypass, out);
        }
    }
}
/// Everything public except the controller, which must stay reachable.
pub fn plan(hosts: &[IpAddr], existing: &[Prefix]) -> io::Result<Vec<Prefix>> {
    let mut bypass = vec![IpAddr::from(KNOWN)];
    bypass.extend(hosts.iter().filter(|h| h.is_ipv4()));
    bypass.sort();
    bypass.dedup();
    if bypass.iter().any(|ip| mesh4().holds(*ip)) || bypass.len() > 16 {
        return Err(other("Unexpected controller addresses."));
    }
    if existing.iter().any(|p| p.len == 1) {
        return Err(other("An existing VPN owns an IPv4 half-default route."));
    }
    let mut known = existing.to_vec();
    known.push(mesh4());
    let mut out = Vec::new();
    for half in Prefix::new(Ipv4Addr::UNSPECIFIED, 0).halves() {
        split(half, &known, 1, &bypass, &mut out);
    }
    if out.is_empty() { Err(other("No IPv4 route available.")) } else { Ok(out) }
}
pub fn plan6(hosts: &[IpAddr], existing: &[Prefix]) -> io::Result<Vec<Prefix>> {
    let root = Prefix::new(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
    let mut bypass: Vec<IpAddr> = hosts.iter().filter(|h| root.holds(**h)).copied().collect();
    bypass.sort();
    bypass.dedup();
    if bypass.len() > 16 {
        return Err(other("Too many controller addresses."));
    }
    if existing.iter().any(|p| p.len > 0 && p.covers(&root)) {
        return Err(other("An existing IPv6 VPN owns the public route."));
    }
    let mut out = Vec::new();
    split(root, existing, 3, &bypass, &mut out);
    if out.is_empty() { Err(other("No IPv6 route available.")) } else { Ok(out) }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Change {
    Route(Prefix, bool),
    Dns(bool),
}
/// Remembers what was changed, so that exactly this is undone.
#[derive(Default)]
struct Exit {
    created: Vec<Prefix>,
    dns: bool,
    on: bool,
}
impl Exit {
    fn pending(&self) -> bool {
        self.dns || !self.created.is_empty()
    }
    fn enable(&mut self, plan: &[Prefix], change: &mut dyn FnMut(Change) -> io::Result<()>) -> io::Result<()> {
        if self.pending() {
            return Err(other("Previous route changes are still pending."));
        }
        let result = (|| {
            for p in plan {
                change(Change::Route(*p, true))?;
                self.created.push(*p);
            }
            self.dns = true;
            change(Change::Dns(true))
        })();
        match result {
            Ok(()) => self.on = true,
            Err(_) => drop(self.disable(change)),
        }
        result
    }
    fn disable(&mut self, change: &mut dyn FnMut(Change) -> io::Result<()>) -> io::Result<()> {
        self.on = false;
        let mut result = Ok(());
        if self.dns {
            match change(Change::Dns(false)) {
                Ok(()) => self.dns = false,
                e => result = e,
            }
        }
        for i in (0..self.created.len()).rev() {
            match change(Change::Route(self.created[i], false)) {
                Ok(()) => drop(self.created.remove(i)),
                e => result = e,
            }
        }
        result
    }
}

fn luid(value: u64) -> NET_LUID_LH {
    NET_LUID_LH { Value: value }
}
/// (adapter, prefix) for every route of the family.
fn routes(family: u16) -> io::Result<Vec<(u64, Prefix)>> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = null_mut();
    // SAFETY: Windows allocates a table of NumEntries rows, freed below.
    unsafe {
        match GetIpForwardTable2(family, &mut table) {
            // This protocol is not installed.
            ERROR_NOT_SUPPORTED | ERROR_NOT_FOUND => return Ok(Vec::new()),
            code => check(code)?,
        }
        let first = (&raw const (*table).Table).cast::<MIB_IPFORWARD_ROW2>();
        let rows = (0..(*table).NumEntries as usize)
            .filter_map(|i| {
                let row = first.add(i);
                let to = &(*row).DestinationPrefix;
                let ip: IpAddr = match to.Prefix.si_family {
                    AF_INET => to.Prefix.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes().into(),
                    AF_INET6 => to.Prefix.Ipv6.sin6_addr.u.Byte.into(),
                    _ => return None,
                };
                Some(((*row).InterfaceLuid.Value, Prefix::new(ip, to.PrefixLength)))
            })
            .collect();
        FreeMibTable(table.cast());
        Ok(rows)
    }
}
fn existing(family: u16, except: u64) -> io::Result<Vec<Prefix>> {
    Ok(routes(family)?.into_iter().filter(|(id, p)| *id != except && p.len != 0).map(|r| r.1).collect())
}
fn configure(id: u64, ip: IpAddr, len: u8, mtu: u32, tries: usize) -> io::Result<()> {
    let family = if ip.is_ipv4() { AF_INET } else { AF_INET6 };
    // SAFETY: plain structures filled by Windows and handed back.
    unsafe {
        let mut row = MIB_IPINTERFACE_ROW::default();
        for i in 0.. {
            row = MIB_IPINTERFACE_ROW { Family: family, InterfaceLuid: luid(id), ..Default::default() };
            match GetIpInterfaceEntry(&mut row) {
                0 => break,
                ERROR_NOT_FOUND if i < tries => sleep(Duration::from_millis(100)),
                e => check(e)?,
            }
        }
        row.SitePrefixLength = 0;
        row.DadTransmits = 0;
        row.NlMtu = mtu;
        row.UseAutomaticMetric = false;
        row.Metric = 3;
        check(SetIpInterfaceEntry(&mut row))?;
        let mut entry = MIB_UNICASTIPADDRESS_ROW::default();
        InitializeUnicastIpAddressEntry(&mut entry);
        entry.Address = inet(ip);
        entry.InterfaceLuid = luid(id);
        entry.OnLinkPrefixLength = len;
        entry.DadState = DAD_PREFERRED;
        check(CreateUnicastIpAddressEntry(&entry))?;
    }
    // The address brings its own on-link route.
    let own = Prefix::new(ip, len);
    for _ in 0..=15 {
        if routes(family)?.contains(&(id, own)) {
            return Ok(());
        }
        sleep(Duration::from_millis(100));
    }
    Err(other("The adapter's mesh route did not appear."))
}
fn change_route(id: u64, p: Prefix, add: bool, metric: u32) -> io::Result<()> {
    // SAFETY: a plain structure filled here.
    unsafe {
        let mut row = MIB_IPFORWARD_ROW2::default();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid = luid(id);
        row.DestinationPrefix.Prefix = p.socket();
        row.DestinationPrefix.PrefixLength = p.len;
        row.NextHop.si_family = if p.v6 { AF_INET6 } else { AF_INET };
        row.SitePrefixLength = 0;
        row.Loopback = false;
        row.AutoconfigureAddress = false;
        row.Publish = false;
        row.Immortal = false;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row.Metric = metric;
        if add {
            return check(CreateIpForwardEntry2(&row));
        }
        match DeleteIpForwardEntry2(&row) {
            ERROR_NOT_FOUND => Ok(()),
            code => check(code),
        }
    }
}
fn change_dns(id: &GUID, on: bool, v6: bool) -> io::Result<()> {
    type Set = unsafe extern "system" fn(GUID, *const DNS_INTERFACE_SETTINGS) -> u32;
    let mut servers = wide(match (on, v6) {
        (false, _) => "",
        (_, true) => "2606:4700:4700::1111,2620:fe::fe",
        _ => "1.1.1.1,9.9.9.9",
    });
    let settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        Flags: (DNS_SETTING_NAMESERVER | if v6 { DNS_SETTING_IPV6 } else { 0 }) as u64,
        NameServer: servers.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: the function has this signature wherever it exists.
    unsafe {
        let lib = GetModuleHandleW(wide("iphlpapi.dll").as_ptr());
        let set = GetProcAddress(lib, c"SetInterfaceDnsSettings".as_ptr().cast()).ok_or_else(last)?;
        check(std::mem::transmute::<unsafe extern "system" fn() -> isize, Set>(set)(*id, &settings))
    }
}

/// A local file without links on its way.
pub fn local_file(path: &Path) -> bool {
    let text = path.to_string_lossy();
    let root = wide(text.chars().take(3).collect::<String>());
    path.is_absolute()
        && !text.starts_with(r"\\")
        // SAFETY: a terminated root such as C:\. 4 is a network drive.
        && unsafe { GetDriveTypeW(root.as_ptr()) } != 4
        && path.ancestors().all(|p| std::fs::symlink_metadata(p).is_ok_and(|m| !is_link(&m)))
        && path.is_file()
}
/// The driver library next to this program, with its exact known content.
pub fn component(folder: &Path) -> io::Result<(PathBuf, std::fs::File, Vec<u8>)> {
    use std::os::windows::fs::OpenOptionsExt;
    let path = folder.join(DLL);
    if !local_file(&path) {
        return Err(io::ErrorKind::NotFound.into());
    }
    // Others may read but not replace it until it is loaded.
    let mut file = std::fs::OpenOptions::new().read(true).share_mode(1).open(&path)?;
    if file.metadata()?.len() > 8 << 20 {
        return Err(bad());
    }
    let mut data = Vec::new();
    io::Read::read_to_end(&mut file, &mut data)?;
    if crate::sys::hex(&sha256(&data)?) != DLL_HASH { Err(bad()) } else { Ok((path, file, data)) }
}
fn signed(path: &Path, file: &std::fs::File) -> bool {
    let name = wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: null_mut(),
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    // SAFETY: all structures live through the call.
    unsafe { WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, (&raw mut data).cast()) == 0 }
}

type Raw = *mut c_void;
#[derive(Clone, Copy)]
struct Driver {
    create: unsafe extern "system" fn(*const u16, *const u16, *const GUID) -> Raw,
    close: unsafe extern "system" fn(Raw),
    luid: unsafe extern "system" fn(Raw, *mut u64),
    start: unsafe extern "system" fn(Raw, u32) -> Raw,
    end: unsafe extern "system" fn(Raw),
    receive: unsafe extern "system" fn(Raw, *mut u32) -> *mut u8,
    release: unsafe extern "system" fn(Raw, *const u8),
    ready: unsafe extern "system" fn(Raw) -> HANDLE,
    allocate: unsafe extern "system" fn(Raw, u32) -> *mut u8,
    send: unsafe extern "system" fn(Raw, *const u8),
}
impl Driver {
    // The library stays loaded for the rest of this short-lived process.
    fn load() -> io::Result<Driver> {
        let exe = std::env::current_exe()?;
        let (path, file, _) = component(exe.parent().ok_or_else(bad)?)?;
        if !signed(&path, &file) {
            return Err(other("Windows did not verify the Wintun signature."));
        }
        // SAFETY: Wintun 0.14.1 with a known hash exports these functions
        // with these signatures. Its own imports come from System32 only.
        unsafe {
            let lib = LoadLibraryExW(wide(&path).as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32);
            if lib.is_null() {
                return Err(last());
            }
            macro_rules! find {
                ($name:literal) => {
                    std::mem::transmute(GetProcAddress(lib, $name.as_ptr().cast()).ok_or_else(last)? as *const c_void)
                };
            }
            Ok(Driver {
                create: find!(c"WintunCreateAdapter"),
                close: find!(c"WintunCloseAdapter"),
                luid: find!(c"WintunGetAdapterLUID"),
                start: find!(c"WintunStartSession"),
                end: find!(c"WintunEndSession"),
                receive: find!(c"WintunReceivePacket"),
                release: find!(c"WintunReleaseReceivePacket"),
                ready: find!(c"WintunGetReadWaitEvent"),
                allocate: find!(c"WintunAllocateSendPacket"),
                send: find!(c"WintunSendPacket"),
            })
        }
    }
}
#[derive(Clone, Copy)]
struct Ring(Raw);
// SAFETY: Wintun allows sending and receiving from different threads.
unsafe impl Send for Ring {}

/// What the helper needs of an adapter; tests use a stand-in.
pub trait Adapter {
    fn write(&mut self, packet: &[u8]) -> io::Result<()>;
    /// Family 4 or 6 limits the exit, 0 allows both.
    fn exit(&mut self, on: bool, family: u8) -> io::Result<()>;
    /// Names and subnets. What does not work is left out.
    fn setup(&mut self, setup: &Setup) -> io::Result<()>;
}
pub struct Tun {
    driver: Driver,
    adapter: Raw,
    session: Raw,
    id: u64,
    guid: GUID,
    v6: bool,
    family: u8,
    exit: Exit,
    setup: Setup,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<()>>,
}
impl Tun {
    /// Creates the adapter for one mesh address. `deliver` gets packets from
    /// Windows and returns false to end; `failed` reports a broken adapter.
    pub fn open(
        slot: u16,
        deliver: impl Fn(&[u8]) + Send + 'static,
        failed: impl FnOnce() + Send + 'static,
    ) -> io::Result<Tun> {
        let driver = Driver::load()?;
        if !mesh_available(&existing(AF_INET, 0)?) {
            return Err(conflict());
        }
        let name = wide(format!("Haha-{}", crate::sys::nonce()?));
        // SAFETY: the driver's functions are used as documented; Drop
        // releases what was created, also when a later step fails.
        unsafe {
            let adapter = (driver.create)(name.as_ptr(), wide("HahaLink").as_ptr(), null());
            if adapter.is_null() {
                return Err(last());
            }
            let mut tun = Tun {
                driver,
                adapter,
                session: null_mut(),
                id: 0,
                guid: GUID::from_u128(0),
                v6: false,
                family: 0,
                exit: Exit::default(),
                setup: Setup::default(),
                stop: Arc::default(),
                reader: None,
            };
            (driver.luid)(adapter, &mut tun.id);
            check(ConvertInterfaceLuidToGuid(&luid(tun.id), &mut tun.guid))?;
            tun.session = (driver.start)(adapter, 4 << 20);
            if tun.session.is_null() {
                return Err(last());
            }
            configure(tun.id, Ipv4Addr::from(0x0acb0000 | slot as u32).into(), 16, 1232, 30)?;
            tun.v6 = existing(AF_INET6, tun.id).is_ok_and(|r| !r.iter().any(|p| p.len > 1 && p.overlaps(&mesh6())))
                && configure(tun.id, hahascale_core::mesh_ipv6(slot).into(), 112, 1280, 15).is_ok();
            let (ring, stop) = (Ring(tun.session), tun.stop.clone());
            tun.reader = Some(std::thread::spawn(move || {
                if read(driver, ring, &stop, deliver).is_err() && !stop.load(Relaxed) {
                    failed();
                }
            }));
            Ok(tun)
        }
    }
    fn change(&mut self, f: impl FnOnce(&mut Exit, &mut dyn FnMut(Change) -> io::Result<()>) -> io::Result<()>) -> io::Result<()> {
        let (id, guid, v6) = (self.id, self.guid, self.family == 6);
        f(&mut self.exit, &mut |c| match c {
            Change::Route(p, add) => change_route(id, p, add, 0),
            Change::Dns(on) => change_dns(&guid, on, v6),
        })
    }
}
fn read(driver: Driver, ring: Ring, stop: &AtomicBool, deliver: impl Fn(&[u8])) -> io::Result<()> {
    // SAFETY: the session outlives this thread, which Drop joins first.
    unsafe {
        let ready = (driver.ready)(ring.0);
        while !stop.load(Relaxed) {
            let mut size = 0;
            let data = (driver.receive)(ring.0, &mut size);
            if data.is_null() {
                match GetLastError() {
                    ERROR_NO_MORE_ITEMS => WaitForSingleObject(ready, 200),
                    e => return Err(io::Error::from_raw_os_error(e as i32)),
                };
                continue;
            }
            deliver(std::slice::from_raw_parts(data, size as usize));
            (driver.release)(ring.0, data);
        }
    }
    Ok(())
}
impl Adapter for Tun {
    fn write(&mut self, packet: &[u8]) -> io::Result<()> {
        // SAFETY: the returned block holds packet.len() bytes until it is sent.
        unsafe {
            let to = (self.driver.allocate)(self.session, packet.len() as u32);
            if to.is_null() {
                return match GetLastError() {
                    // The ring is full. Datagrams may be dropped.
                    ERROR_BUFFER_OVERFLOW => Ok(()),
                    e => Err(io::Error::from_raw_os_error(e as i32)),
                };
            }
            to.copy_from_nonoverlapping(packet.as_ptr(), packet.len());
            (self.driver.send)(self.session, to);
        }
        Ok(())
    }
    fn exit(&mut self, on: bool, family: u8) -> io::Result<()> {
        if on && !exit_supported() {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if on && !self.v6 {
            let id = self.id;
            let public = Prefix::new(Ipv6Addr::new(0x2000, 0, 0, 0, 0, 0, 0, 0), 3);
            // IPv6 traffic would otherwise bypass the exit.
            if family == 6 || routes(AF_INET6)?.iter().any(|(i, p)| *i != id && p.v6 && (p.len == 0 || p.overlaps(&public))) {
                return Err(other("Cannot route IPv6 through this adapter."));
            }
        }
        if on == self.exit.on {
            if on && family != self.family {
                self.change(|_, f| f(Change::Dns(false)))?;
                self.family = family;
                self.change(|_, f| f(Change::Dns(true)))?;
            }
            return Ok(());
        }
        if !on {
            return self.change(|e, f| e.disable(f));
        }
        let hosts: Vec<IpAddr> = CONTROLLER.to_socket_addrs()?.map(|a| a.ip()).collect();
        let mut wanted = plan(&hosts, &existing(AF_INET, self.id)?)?;
        if self.v6 {
            wanted.extend(plan6(&hosts, &existing(AF_INET6, self.id)?)?);
        }
        self.family = family;
        self.change(|e, f| e.enable(&wanted, f))
    }
    fn setup(&mut self, setup: &Setup) -> io::Result<()> {
        let prefix = |n: &Net| Prefix::new(n.address(), n.bits());
        let mut result = Ok(());
        for net in self.setup.nets.iter().filter(|n| !setup.nets.contains(n)) {
            let _ = change_route(self.id, prefix(net), false, FAR);
        }
        let mut nets: Vec<Net> = self.setup.nets.iter().filter(|n| setup.nets.contains(n)).copied().collect();
        for net in &setup.nets {
            if !nets.contains(net) {
                match change_route(self.id, prefix(net), true, FAR) {
                    Ok(()) => nets.push(*net),
                    e => result = e,
                }
            }
        }
        self.setup.nets = nets;
        let whole: &[String] = if setup.names { &setup.whole } else { &[] };
        if setup.names != self.setup.names || whole != self.setup.whole {
            match nrpt::set(&self.guid, setup.names, whole) {
                Ok(()) => (self.setup.names, self.setup.whole) = (setup.names, whole.to_vec()),
                e => result = e,
            }
        }
        result
    }
}
impl Drop for Tun {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
        if let Some(t) = self.reader.take() {
            let _ = t.join();
        }
        if self.setup.names {
            let _ = nrpt::set(&self.guid, false, &[]);
        }
        // Removing the adapter also removes whatever could not be undone.
        let _ = self.change(|e, f| e.disable(f));
        // SAFETY: nothing uses the session any more.
        unsafe {
            if !self.session.is_null() {
                (self.driver.end)(self.session);
            }
            (self.driver.close)(self.adapter);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn v4(text: &str, len: u8) -> Prefix {
        Prefix::new(text.parse::<IpAddr>().unwrap(), len)
    }
    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }
    #[test]
    fn a_foreign_mesh_route_is_a_conflict() {
        assert!(mesh_available(&[v4("0.0.0.0", 0), v4("0.0.0.0", 1), v4("10.202.0.0", 16), v4("192.168.0.0", 16)]));
        for bad in [v4("10.0.0.0", 8), v4("10.203.0.0", 16), v4("10.203.9.0", 24), v4("10.203.0.1", 32), v4("0.0.0.0", 2)] {
            assert!(!mesh_available(&[bad]));
        }
    }
    #[test]
    fn the_plan_covers_everything_but_the_controller() {
        let hosts = [ip("203.0.113.17"), ip("2001:db8::2")];
        let p = plan(&hosts, &[]).unwrap();
        let has = |p: &[Prefix], t| p.iter().any(|v| v.holds(ip(t)));
        for no in ["47.103.102.223", "203.0.113.17"] {
            assert!(!has(&p, no), "{no}");
        }
        for yes in ["1.1.1.1", "9.9.9.9", "47.103.102.222", "203.0.113.18", "255.255.255.255", "0.0.0.0"] {
            assert!(has(&p, yes), "{yes}");
        }
        assert!(p.iter().enumerate().all(|(i, a)| p[..i].iter().all(|b| !a.overlaps(b)) && (1..=32).contains(&a.len)));
        let size: u64 = p.iter().map(|v| 1u64 << (32 - v.len)).sum();
        assert_eq!(size, (1 << 32) - 2);
        let lan = plan(&hosts, &[v4("192.168.1.0", 24)]).unwrap();
        assert!(!lan.iter().any(|v| v.len >= 24 && v.holds(ip("192.168.1.9"))));
        assert!(plan(&hosts, &[v4("0.0.0.0", 1)]).is_err() && plan(&[ip("10.203.0.9")], &[]).is_err());
        let six = plan6(&hosts, &[]).unwrap();
        assert!(!has(&six, "2001:db8::2") && has(&six, "2001:db8::3") && has(&six, "2606:4700::1111"));
        assert!(!has(&six, "fd73:6861:6861::1") && !has(&six, "fe80::1") && !has(&six, "::1"));
        assert!(plan6(&hosts, &[v4("2000::", 3)]).is_err() && plan6(&hosts, &[v4("::", 1)]).is_err());
    }
    #[test]
    fn changes_are_rolled_back_exactly() {
        let wanted = plan(&[], &[]).unwrap();
        for fail in 0..=wanted.len() + 1 {
            let (mut active, mut n) = (Vec::new(), 0);
            let mut e = Exit::default();
            let result = e.enable(&wanted, &mut |c| {
                if matches!(c, Change::Route(_, true) | Change::Dns(true)) {
                    n += 1;
                    if n == fail {
                        return Err(bad());
                    }
                }
                match c {
                    Change::Route(p, true) => active.push(Some(p)),
                    Change::Dns(true) => active.push(None),
                    Change::Route(p, false) => active.retain(|v| *v != Some(p)),
                    Change::Dns(false) => active.retain(|v| v.is_some()),
                }
                Ok(())
            });
            assert_eq!(result.is_ok(), fail == 0);
            assert_eq!((e.on, active.len()), if fail == 0 { (true, wanted.len() + 1) } else { (false, 0) });
            assert_eq!(e.pending(), fail == 0);
        }
        // A failed removal stays recorded for the next attempt.
        let mut e = Exit::default();
        e.enable(&wanted, &mut |_| Ok(())).unwrap();
        assert!(e.disable(&mut |c| if c == Change::Route(wanted[0], false) { Err(bad()) } else { Ok(()) }).is_err());
        assert_eq!((e.created.len(), e.dns), (1, false));
        assert!(e.disable(&mut |_| Ok(())).is_ok() && !e.pending());
    }
    #[test]
    fn this_computer_answers_the_same_queries() {
        assert!(windows_build() >= 10240);
        assert!(routes(AF_INET).unwrap().iter().any(|(id, p)| *id != 0 && p.holds(ip("127.0.0.1"))));
        routes(AF_INET6).unwrap();
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").canonicalize().unwrap();
        let folder = PathBuf::from(folder.to_string_lossy().trim_start_matches(r"\\?\")).join("Wintun");
        let (path, file, _) = component(&folder).unwrap();
        assert!(signed(&path, &file));
        assert!(component(&std::env::temp_dir()).is_err());
        let exe = std::env::current_exe().unwrap();
        assert!(!signed(&exe, &std::fs::File::open(&exe).unwrap()));
    }
}
