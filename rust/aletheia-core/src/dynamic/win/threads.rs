//! The thread table (T08 §4.4).
//!
//! Threads and their handles come from `CREATE_PROCESS` and `CREATE_THREAD`
//! debug events, as in `aletheia/debugger.py`; nothing is reopened per step.
//! The table is generic over the handle so it carries no platform code. It
//! keeps at most [`MAX_THREADS`] entries: when full it drops exited threads,
//! and when every entry is live it counts the newcomer as untracked (no
//! hardware breakpoints reach it), which the engine reports as a diagnostic.

use crate::dynamic::target::ThreadInfo;

/// Per-session thread budget (T08 §4.3: 4,096 modules and threads).
pub const MAX_THREADS: usize = 4096;

#[derive(Debug)]
pub struct ThreadTable<H> {
    infos: Vec<ThreadInfo>,
    handles: Vec<Option<H>>,
    untracked: u64,
}

impl<H: Copy> Default for ThreadTable<H> {
    fn default() -> Self {
        Self {
            infos: Vec::new(),
            handles: Vec::new(),
            untracked: 0,
        }
    }
}

impl<H: Copy> ThreadTable<H> {
    pub fn new() -> Self {
        Self::default()
    }

    fn live_index(&self, tid: u32) -> Option<usize> {
        self.infos
            .iter()
            .position(|info| info.tid == tid && info.exited_seq.is_none())
    }

    /// Adds a thread; false when the table is full of live threads.
    pub fn insert(&mut self, info: ThreadInfo, handle: H) -> bool {
        if let Some(index) = self.live_index(info.tid) {
            self.infos[index] = info;
            self.handles[index] = Some(handle);
            return true;
        }
        if self.infos.len() >= MAX_THREADS {
            let mut kept_infos = Vec::with_capacity(self.infos.len());
            let mut kept_handles = Vec::with_capacity(self.handles.len());
            for (info, handle) in self.infos.drain(..).zip(self.handles.drain(..)) {
                if info.exited_seq.is_none() {
                    kept_infos.push(info);
                    kept_handles.push(handle);
                }
            }
            self.infos = kept_infos;
            self.handles = kept_handles;
        }
        if self.infos.len() >= MAX_THREADS {
            self.untracked = self.untracked.saturating_add(1);
            return false;
        }
        self.infos.push(info);
        self.handles.push(Some(handle));
        true
    }

    /// Marks a live thread exited and returns the handle it no longer has.
    pub fn exit(&mut self, tid: u32, seq: u64, code: u32) -> Option<H> {
        let index = self.live_index(tid)?;
        self.infos[index].exited_seq = Some(seq);
        self.infos[index].exit_code = Some(code);
        self.handles[index].take()
    }

    pub fn handle(&self, tid: u32) -> Option<H> {
        self.handles[self.live_index(tid)?]
    }

    /// Live threads and their handles.
    pub fn live(&self) -> Vec<(u32, H)> {
        self.infos
            .iter()
            .zip(&self.handles)
            .filter_map(|(info, handle)| Some((info.tid, (*handle)?)))
            .collect()
    }

    pub fn infos(&self) -> &[ThreadInfo] {
        &self.infos
    }

    pub fn untracked(&self) -> u64 {
        self.untracked
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(tid: u32, seq: u64) -> ThreadInfo {
        ThreadInfo {
            tid,
            start_va: 0x1000 + u64::from(tid),
            teb: 0,
            created_seq: seq,
            exited_seq: None,
            exit_code: None,
        }
    }

    #[test]
    fn exited_threads_keep_their_record_and_lose_their_handle() {
        let mut table = ThreadTable::new();
        assert!(table.insert(info(10, 1), 100u32));
        assert!(table.insert(info(11, 2), 101u32));
        assert_eq!(table.handle(11), Some(101));
        assert_eq!(table.exit(11, 5, 3), Some(101));
        assert_eq!(table.handle(11), None);
        assert_eq!(table.exit(11, 6, 3), None);
        assert_eq!(table.live(), vec![(10, 100)]);
        let exited = &table.infos()[1];
        assert_eq!((exited.exited_seq, exited.exit_code), (Some(5), Some(3)));
        // A reused thread id is a new live entry.
        assert!(table.insert(info(11, 7), 102u32));
        assert_eq!(table.handle(11), Some(102));
        assert_eq!(table.infos().len(), 3);
    }

    #[test]
    fn a_full_table_drops_exited_threads_then_counts_untracked_ones() {
        let mut table = ThreadTable::new();
        for tid in 0..MAX_THREADS as u32 {
            assert!(table.insert(info(tid, u64::from(tid)), tid));
        }
        table.exit(0, 9999, 0);
        // The exited entry makes room.
        assert!(table.insert(info(50_000, 10_000), 1));
        assert_eq!(table.infos().len(), MAX_THREADS);
        assert!(table.infos().iter().all(|info| info.tid != 0));
        // Every entry is live now.
        assert!(!table.insert(info(50_001, 10_001), 2));
        assert_eq!(table.untracked(), 1);
        assert_eq!(table.handle(50_001), None);
    }
}
