//! Host-side scheduling for opaque provider notifications.
use std::collections::VecDeque;
use std::num::NonZeroU16;
use std::time::Duration;

use arkret_push::blind_payload_sanitizer::{BlindPayloadError, sanitize_blind_payload};
use serde_json::Value;

pub fn validate_blind_wakeup_payload(payload: &Value) -> Result<(), BlindPayloadError> {
    sanitize_blind_payload(payload)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WakeupPlan {
    /// Fetch authoritative pending events, then evaluate private rules locally.
    Sync,
    /// Arm one timer for this monotonic deadline. Never postpone an earlier timer.
    ScheduleBatch(Duration),
    /// A pending timer already covers this wakeup.
    Coalesced,
}

/// Keep one instance per installation. Supply elapsed monotonic time on every call.
/// Neither notification content nor target identifiers are retained.
#[derive(Debug)]
pub struct WakeupCoordinator {
    aggressive_wakeup_threshold: NonZeroU16,
    dispatches: VecDeque<Duration>,
    pending: Option<Duration>,
}

impl Default for WakeupCoordinator {
    fn default() -> Self {
        Self::new(NonZeroU16::new(30).unwrap())
    }
}

impl WakeupCoordinator {
    pub fn new(aggressive_wakeup_threshold: NonZeroU16) -> Self {
        Self {
            aggressive_wakeup_threshold,
            dispatches: VecDeque::new(),
            pending: None,
        }
    }

    pub fn receive(
        &mut self,
        payload: &Value,
        now: Duration,
    ) -> Result<WakeupPlan, BlindPayloadError> {
        validate_blind_wakeup_payload(payload)?;
        Ok(self.dispatch(now))
    }

    /// A stale timer must not dispatch a second sync.
    pub fn flush_due(&mut self, now: Duration) -> Option<WakeupPlan> {
        self.pending.filter(|deadline| now >= *deadline)?;
        Some(self.dispatch(now))
    }

    fn dispatch(&mut self, now: Duration) -> WakeupPlan {
        const WINDOW: Duration = Duration::from_secs(60);
        while self
            .dispatches
            .front()
            .is_some_and(|time| now.saturating_sub(*time) >= WINDOW)
        {
            self.dispatches.pop_front();
        }
        if self.dispatches.len() < usize::from(self.aggressive_wakeup_threshold.get()) {
            self.pending = None;
            self.dispatches.push_back(now);
            WakeupPlan::Sync
        } else if self.pending.is_some() {
            WakeupPlan::Coalesced
        } else {
            let due = self.dispatches[0].saturating_add(WINDOW);
            self.pending = Some(due);
            WakeupPlan::ScheduleBatch(due)
        }
    }
}
