//! Privileged Linux adapter helper. It is the only component that runs as root.
//! Standard input is a private AF_UNIX socket from the desktop shell. The TUN
//! descriptor goes out over it, and closing it undoes every change made here.
//! Uses netlink directly, so no distribution tool or interpreter is needed.
#[cfg(target_os = "linux")]
#[path = "adapter/dns.rs"]
mod dns;
#[cfg(target_os = "linux")]
#[path = "adapter/netlink.rs"]
mod netlink;
#[cfg(target_os = "linux")]
#[path = "adapter/worker.rs"]
mod worker;

fn main() {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("hahascale-adapter {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    #[cfg(target_os = "linux")]
    if let [address] = args.as_slice() {
        std::process::exit(worker::main(address));
    }
    eprintln!("Started by hahascale. Not a user command.");
    std::process::exit(2);
}
