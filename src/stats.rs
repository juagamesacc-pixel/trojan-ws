use std::sync::atomic::{AtomicU64, Ordering};

/// Lock-free runtime counters for zero-overhead observability.
#[derive(Debug, Default)]
pub struct Stats {
    pub active_connections: AtomicU64,
    pub total_connections: AtomicU64,
    pub rejected_connections: AtomicU64,
    pub auth_failures: AtomicU64,
    pub connect_errors: AtomicU64,
    pub relay_errors: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

impl Stats {
    pub fn on_conn_start(&self) {
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_conn_end(&self) {
        self.active_connections.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn on_rejected(&self) {
        self.rejected_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_auth_failure(&self) {
        self.auth_failures.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_connect_error(&self) {
        self.connect_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn on_relay_error(&self) {
        self.relay_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub fn add_up(&self, bytes: u64) {
        self.bytes_up.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn add_down(&self, bytes: u64) {
        self.bytes_down.fetch_add(bytes, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            active: self.active_connections.load(Ordering::Relaxed),
            total: self.total_connections.load(Ordering::Relaxed),
            rejected: self.rejected_connections.load(Ordering::Relaxed),
            auth_failures: self.auth_failures.load(Ordering::Relaxed),
            connect_errors: self.connect_errors.load(Ordering::Relaxed),
            relay_errors: self.relay_errors.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StatsSnapshot {
    pub active: u64,
    pub total: u64,
    pub rejected: u64,
    pub auth_failures: u64,
    pub connect_errors: u64,
    pub relay_errors: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

/// RAII guard guaranteeing `active_connections` is always decremented,
/// even on early return, error, or task panic unwind.
pub struct ActiveConnGuard<'a> {
    stats: &'a Stats,
}

impl<'a> ActiveConnGuard<'a> {
    pub fn enter(stats: &'a Stats) -> Self {
        stats.on_conn_start();
        Self { stats }
    }
}

impl Drop for ActiveConnGuard<'_> {
    fn drop(&mut self) {
        self.stats.on_conn_end();
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.2} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.2} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
