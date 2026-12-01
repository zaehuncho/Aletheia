#[cfg(any(not(windows), test))]
use aletheia_core::cancellation::Cancellation;
use aletheia_core::cancellation::Cancelled;
use std::sync::{Arc, Mutex};

#[cfg(windows)]
type Signal = crate::static_worker::Event;
#[cfg(not(windows))]
type Signal = std::sync::atomic::AtomicBool;

#[derive(Clone)]
pub struct JobCancellation(Arc<Signal>);

impl JobCancellation {
    pub fn new() -> Result<Self, String> {
        #[cfg(windows)]
        let signal = Signal::new().map_err(|error| error.to_string())?;
        #[cfg(not(windows))]
        let signal = Signal::new(false);
        Ok(Self(Arc::new(signal)))
    }

    pub fn cancel(&self) -> Result<(), String> {
        #[cfg(windows)]
        {
            self.0.signal().map_err(|error| error.to_string())
        }
        #[cfg(not(windows))]
        {
            self.0.store(true, std::sync::atomic::Ordering::Release);
            Ok(())
        }
    }

    pub fn is_cancelled(&self) -> bool {
        #[cfg(windows)]
        {
            self.0.is_signalled()
        }
        #[cfg(not(windows))]
        {
            self.0.load(std::sync::atomic::Ordering::Acquire)
        }
    }

    #[cfg(windows)]
    pub(crate) fn event(&self) -> &Signal {
        &self.0
    }
}

pub(crate) fn check(cancel: Option<&JobCancellation>) -> Result<(), String> {
    if cancel.is_some_and(JobCancellation::is_cancelled) {
        Err(Cancelled.to_string())
    } else {
        Ok(())
    }
}

#[cfg(any(not(windows), test))]
pub(crate) fn with_local<T>(
    cancel: Option<&JobCancellation>,
    operation: impl FnOnce(Cancellation<'_>) -> T,
) -> T {
    let cancelled = || cancel.is_some_and(JobCancellation::is_cancelled);
    operation(Cancellation::new(&cancelled))
}

#[derive(Default)]
pub(crate) struct Registry(Mutex<RegistryState>);

#[derive(Default)]
struct RegistryState {
    next_id: u32,
    active: Vec<(u32, String, JobCancellation)>,
}

pub(crate) struct Registration<'a> {
    registry: &'a Registry,
    pub(crate) id: u32,
}

impl Registry {
    pub(crate) fn register(
        &self,
        owner: String,
        cancel: JobCancellation,
    ) -> Result<Registration<'_>, String> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| "static cancellation registry failed")?;
        let id = state
            .next_id
            .checked_add(1)
            .ok_or("static cancellation IDs exhausted")?;
        state.next_id = id;
        state.active.push((id, owner, cancel));
        Ok(Registration { registry: self, id })
    }

    pub(crate) fn cancel(&self, owner: &str, id: u32) -> Result<(), String> {
        let state = self
            .0
            .lock()
            .map_err(|_| "static cancellation registry failed")?;
        if let Some((_, _, cancel)) = state
            .active
            .iter()
            .find(|(key, label, _)| *key == id && owner == label)
        {
            cancel.cancel()?;
        }
        Ok(())
    }
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.registry.0.lock() {
            state.active.retain(|(id, _, _)| *id != self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cancellation_is_scoped_to_the_registered_job_and_webview() {
        let registry = Registry::default();
        let original = JobCancellation::new().unwrap();
        let registration = registry.register("main".into(), original.clone()).unwrap();
        registry.cancel("other", registration.id).unwrap();
        assert!(!original.is_cancelled());
        registry.cancel("main", registration.id).unwrap();
        assert!(original.is_cancelled());
        let old_id = registration.id;
        drop(registration);
        let next = JobCancellation::new().unwrap();
        let registration = registry.register("main".into(), next.clone()).unwrap();
        assert_ne!(registration.id, old_id);
        registry.cancel("main", old_id).unwrap();
        assert!(!next.is_cancelled());
    }
}
