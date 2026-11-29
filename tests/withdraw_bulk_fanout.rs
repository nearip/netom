//! Heap cost of one BMP session teardown fanned out through a gate.
//!
//! A BMP TCP drop withdraws the parent session and every ADD-PATH
//! path-child in one `Update::WithdrawBulk` (4.47M entries in production,
//! 2026-11-29). A gate hands each active downstream its own clone of the
//! `Update`, so the cost of a clone decides the peak. Production wiring
//! (k8s netom.conf): bmp-in -> {rib -> null-out, clickhouse-out}. null-out
//! suspends its link, so the rib's gate has no active receiver; the
//! production case models that. A second case makes the rib's downstream
//! active, as any target reading from the rib would be.
//!
//! Reported per case: the peak of live heap bytes (bytes requested from the
//! allocator, counted by the wrapper below; not RSS) while building the
//! teardown list, and separately while dispatching it.
//!
//! It is its own test binary because it installs a global allocator.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;

use async_trait::async_trait;
use netom::comms::{AnyDirectUpdate, DirectUpdate, Gate};
use netom::payload::{Update, WithdrawBulkEntry};

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grow(n: usize) {
    let now = LIVE.fetch_add(n, Relaxed) + n;
    PEAK.fetch_max(now, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            grow(layout.size());
        }
        p
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            grow(layout.size());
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
                grow(new_size - layout.size());
            } else {
                LIVE.fetch_sub(layout.size() - new_size, Relaxed);
            }
        }
        p
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// Path-children withdrawn by one BMP session drop, 2026-11-29.
const ENTRIES: u32 = 4_470_000;

/// The teardown as `disconnect_into_register` builds it: one entry per
/// session and path-child, no snapshot.
fn teardown(n: u32) -> Update {
    let entries: Vec<WithdrawBulkEntry> =
        (0..n).map(|id| (id, None)).collect();
    Update::WithdrawBulk(entries.into())
}

/// The rib unit: splits the ids as `RibUnit` does, then forwards the
/// `Update` through its own gate.
#[derive(Debug)]
struct Rib {
    gate: Arc<Gate>,
}

#[async_trait]
impl DirectUpdate for Rib {
    async fn direct_update(&self, update: Update) {
        if let Update::WithdrawBulk(ref entries) = update {
            let remove: Vec<u32> = entries
                .iter()
                .filter(|(_, info)| info.is_none())
                .map(|(id, _)| *id)
                .collect();
            std::hint::black_box(&remove);
        }
        self.gate.update_data(update).await;
    }
}

impl AnyDirectUpdate for Rib {}

/// A downstream that walks every entry: the null sink after the rib, and the
/// ClickHouse history writer (one withdraw row per entry).
#[derive(Debug, Default)]
struct Walk {
    seen: AtomicUsize,
    /// Address of the entries this downstream received.
    list_at: AtomicUsize,
}

#[async_trait]
impl DirectUpdate for Walk {
    async fn direct_update(&self, update: Update) {
        if let Update::WithdrawBulk(entries) = update {
            self.list_at.store(entries.as_ptr() as usize, Relaxed);
            for (id, info) in entries.iter() {
                std::hint::black_box((id, info.is_some()));
                self.seen.fetch_add(1, Relaxed);
            }
        }
    }
}

impl AnyDirectUpdate for Walk {}

fn run_gate(gate: Arc<Gate>) {
    tokio::spawn(async move { while gate.process().await.is_ok() {} });
}

fn mib(n: usize) -> f64 {
    n as f64 / (1024.0 * 1024.0)
}

/// Peak live heap above the starting level while `f` runs.
async fn peak_of<T, F: std::future::Future<Output = T>>(f: F) -> (T, usize) {
    let base = LIVE.load(Relaxed);
    PEAK.store(base, Relaxed);
    let out = f.await;
    (out, PEAK.load(Relaxed).saturating_sub(base))
}

struct Case {
    build: usize,
    dispatch: usize,
    /// The downstream read the producer's own list, not a copy.
    shared: bool,
}

async fn measure(rib_downstream_active: bool) -> Case {
    let (bmp_gate, mut bmp_agent) = Gate::new(8);
    let (rib_gate, mut rib_agent) = Gate::new(8);
    let bmp_gate = Arc::new(bmp_gate);
    let rib_gate = Arc::new(rib_gate);
    run_gate(bmp_gate.clone());
    run_gate(rib_gate.clone());

    let rib = Arc::new(Rib {
        gate: rib_gate.clone(),
    });
    let history = Arc::new(Walk::default());
    let rib_downstream = Arc::new(Walk::default());

    let mut rib_link = bmp_agent.create_link();
    rib_link.set_direct_update_target(rib.clone());
    rib_link.connect(false).await.unwrap();
    let mut history_link = bmp_agent.create_link();
    history_link.set_direct_update_target(history.clone());
    history_link.connect(false).await.unwrap();
    let mut downstream_link = rib_agent.create_link();
    downstream_link.set_direct_update_target(rib_downstream.clone());
    // null-out suspends its sources: subscribed, never sent to.
    downstream_link
        .connect(!rib_downstream_active)
        .await
        .unwrap();

    let (update, build) = peak_of(async { teardown(ENTRIES) }).await;
    let Update::WithdrawBulk(ref entries) = update else {
        unreachable!()
    };
    let produced_at = entries.as_ptr() as usize;
    let ((), dispatch) = peak_of(bmp_gate.update_data(update)).await;

    assert_eq!(history.seen.load(Relaxed), ENTRIES as usize);
    let expected = if rib_downstream_active {
        ENTRIES as usize
    } else {
        0
    };
    assert_eq!(rib_downstream.seen.load(Relaxed), expected);
    let shared = history.list_at.load(Relaxed) == produced_at
        && (!rib_downstream_active
            || rib_downstream.list_at.load(Relaxed) == produced_at);
    Case {
        build,
        dispatch,
        shared,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn teardown_fanout_peak_heap() {
    let entry = std::mem::size_of::<WithdrawBulkEntry>();
    assert!(entry <= 16, "entry {entry} B: the snapshot is inline again");
    let list = ENTRIES as usize * entry;
    println!(
        "[INFO] teardown of {ENTRIES} entries, entry {entry} B, list {:.1} MiB, Update {} B",
        mib(list),
        std::mem::size_of::<Update>(),
    );
    for (name, active) in [
        ("production (null-out suspended)", false),
        ("rib downstream active", true),
    ] {
        let case = measure(active).await;
        println!(
            "[INFO] {name}: build peak +{:.1} MiB, dispatch peak +{:.1} MiB ({} B), shared {}",
            mib(case.build),
            mib(case.dispatch),
            case.dispatch,
            case.shared,
        );
        // A gate hop must hand over the producer's list, not a copy; the
        // dispatch then costs less than one list (the rib's id split).
        assert!(case.shared, "{name}: a downstream received a copy");
        assert!(
            case.dispatch < list,
            "{name}: dispatch peak {} B",
            case.dispatch
        );
    }
}
