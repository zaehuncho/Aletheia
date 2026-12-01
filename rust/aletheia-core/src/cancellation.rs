//! Optional checkpoints for callers that can cancel a static operation.

#[derive(Debug, thiserror::Error)]
#[error("Static analysis was canceled.")]
pub struct Cancelled;

#[derive(Clone, Copy)]
pub struct Cancellation<'a>(Option<&'a dyn Fn() -> bool>);

impl<'a> Cancellation<'a> {
    pub const NEVER: Self = Self(None);

    pub fn new(is_cancelled: &'a dyn Fn() -> bool) -> Self {
        Self(Some(is_cancelled))
    }

    pub fn check(self) -> Result<(), Cancelled> {
        if self.0.is_some_and(|check| check()) {
            Err(Cancelled)
        } else {
            Ok(())
        }
    }
}
