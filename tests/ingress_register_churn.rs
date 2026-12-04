//! Heap cost of the ingress register across an ADD-PATH re-send burst.
//!
//! The register holds one entry per ADD-PATH path-child, `(session,
//! path_id)`. When a route reflector re-sends its table with new path ids,
//! every path gets a fresh child before the old ones are retired and
//! reclaimed, so the entry count climbs by the size of the re-send and then
//! falls back. The table never shrinks: a burst that crosses the load-factor
//! threshold doubles the bucket array for good. With the entry stored inline
//! in the bucket, one doubling cost about 3 GiB in production (2026-12-04,
//! 08:12Z, two reflectors re-sending ~1.4M paths each).
//!
//! The test loads a register, replays a re-send burst (new children, then
//! the old ones retired and reclaimed as the RIB's GC does), and replays it
//! a second time. Reported per phase: live heap bytes requested from the
//! allocator (counted by the wrapper below, not RSS) and the largest single
//! allocation, which is the register's bucket array.
//!
//! Sizes come from `NETOM_CHURN_BASE` and `NETOM_CHURN_BURST` (default
//! 5,000,000 and 2,800,000, the production shape). It is its own test binary
//! because it installs a global allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use inetnum::asn::Asn;
use netom::ingress::register::IngressState;
use netom::ingress::{IngressId, IngressInfo, IngressType, Register};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static LARGEST: AtomicUsize = AtomicUsize::new(0);

fn grow(n: usize, size: usize) {
    let now = LIVE.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(now, Relaxed);
    LARGEST.fetch_max(size, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grow(layout.size(), layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grow(layout.size(), layout.size());
        }
        p
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        LIVE.fetch_sub(layout.size(), Relaxed);
    }

    unsafe fn realloc(
        &self,
        ptr: *mut u8,
        layout: Layout,
        new_size: usize,
    ) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, new_size) };
        if !p.is_null() {
            if new_size >= layout.size() {
                grow(new_size - layout.size(), new_size);
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Relaxed);
            }
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn env_or(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn mib(n: usize) -> f64 {
    n as f64 / (1024.0 * 1024.0)
}

/// Sessions the children hang off; ids above every child id.
const SESSIONS: u32 = 16;

/// A path-child as the BMP state machine mints it.
fn child(session: IngressId, path_id: u32) -> IngressInfo {
    IngressInfo::new()
        .with_ingress_type(IngressType::BgpPath)
        .with_parent_ingress(session)
        .with_path_id(path_id)
        .with_state(IngressState::Connected)
        .with_remote_addr("192.0.2.1".parse::<IpAddr>().unwrap())
        .with_remote_asn(Asn::from_u32(64512))
        .with_bgp_id([192, 0, 2, 1])
}

struct Phase {
    live: usize,
    peak: usize,
    largest: usize,
}

/// Run `f`, returning live heap after it, its peak, and the largest single
/// allocation made while it ran.
fn phase(f: impl FnOnce()) -> Phase {
    PEAK.store(LIVE.load(Relaxed), Relaxed);
    LARGEST.store(0, Relaxed);
    f();
    Phase {
        live: LIVE.load(Relaxed),
        peak: PEAK.load(Relaxed),
        largest: LARGEST.load(Relaxed),
    }
}

fn report(name: &str, before: usize, p: &Phase) {
    println!(
        "[INFO] {name}: live {:.1} MiB ({:+.1}), peak {:.1} MiB, largest allocation {:.1} MiB",
        mib(p.live),
        mib(p.live) - mib(before),
        mib(p.peak),
        mib(p.largest),
    );
}

/// Insert fresh children `first..first+n`, one per path id.
fn mint(reg: &Register, first: u32, n: u32) {
    for id in first..first + n {
        reg.update_info(id, child(u32::MAX - SESSIONS + id % SESSIONS, id));
    }
}

/// Retire and reclaim children `first..first+n`: the RIB marks an emptied
/// path-child disconnected, then its GC removes it.
fn reclaim(reg: &Register, first: u32, n: u32) {
    for id in first..first + n {
        assert!(reg.retire_empty_path_child(id));
        assert!(reg.remove_if_disconnected(id).is_some());
    }
}

#[test]
fn register_readd_burst_heap() {
    let base = env_or("NETOM_CHURN_BASE", 5_000_000);
    let burst = env_or("NETOM_CHURN_BURST", 2_800_000);

    let info = std::mem::size_of::<IngressInfo>();
    println!(
        "[INFO] size_of IngressInfo {info} B, (IngressId, IngressInfo) {} B, (IngressId, Box<IngressInfo>) {} B",
        std::mem::size_of::<(IngressId, IngressInfo)>(),
        std::mem::size_of::<(IngressId, Box<IngressInfo>)>(),
    );
    println!("[INFO] base {base} children, re-send burst {burst}");

    let reg = Register::default();
    let start = LIVE.load(Relaxed);
    let load = phase(|| mint(&reg, 0, base));
    report("load", start, &load);

    // First re-send: new children for every re-sent path, then the old ones
    // go. The entry count peaks at base + burst.
    let burst1 = phase(|| mint(&reg, base, burst));
    report("re-send 1, new children", load.live, &burst1);
    let gc1 = phase(|| reclaim(&reg, 0, burst));
    report("re-send 1, old children reclaimed", burst1.live, &gc1);

    // Second re-send of the same size: the table already has room.
    let burst2 = phase(|| mint(&reg, base + burst, burst));
    report("re-send 2, new children", gc1.live, &burst2);
    let gc2 = phase(|| reclaim(&reg, burst, burst));
    report("re-send 2, old children reclaimed", burst2.live, &gc2);

    assert_eq!(reg.memory_summary().total, base as usize);

    // The bucket array is the largest allocation. At the peak entry count
    // the table has next_pow2(entries * 8 / 7) buckets; a bucket that holds
    // the entry by pointer is 16 bytes plus one control byte. Inline entries
    // (hundreds of bytes per bucket) fail this.
    let peak_entries = (base + burst) as usize;
    let buckets = (peak_entries * 8).div_ceil(7).next_power_of_two().max(16);
    let bound = buckets * 24;
    let largest = load.largest.max(burst1.largest).max(burst2.largest);
    println!(
        "[INFO] table bound {:.1} MiB for {buckets} buckets, largest seen {:.1} MiB",
        mib(bound),
        mib(largest),
    );
    assert!(
        largest <= bound,
        "largest allocation {largest} B exceeds {bound} B: entries are inline in the buckets again"
    );
}
