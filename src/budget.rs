//! Per-transaction CPU budget.
//!
//! The transaction sets a thread-local deadline while it evaluates rules; the
//! regex engine and the evaluator check it at bounded intervals. When the
//! deadline passes, the evaluation stops and the transaction fails closed
//! (CorusTimeBudget). Outside a transaction no deadline is set and nothing
//! changes, so library users that never set one see no difference.

use std::cell::Cell;
use std::time::Instant;

thread_local! {
    static DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Restores the previous deadline when dropped (deadlines nest safely).
pub struct DeadlineGuard {
    prev: Option<Instant>,
}

impl Drop for DeadlineGuard {
    fn drop(&mut self) {
        let prev = self.prev;
        DEADLINE.with(|d| d.set(prev));
    }
}

/// Installs `deadline` for the current thread until the guard is dropped.
pub fn enter(deadline: Option<Instant>) -> DeadlineGuard {
    let prev = DEADLINE.with(|d| d.replace(deadline));
    DeadlineGuard { prev }
}

/// True once the current deadline (if any) has passed.
#[inline]
pub fn expired() -> bool {
    DEADLINE.with(|d| d.get().is_some_and(|t| Instant::now() >= t))
}

/// `Err(Timeout)` once the current deadline (if any) has passed.
#[inline]
pub fn check() -> Result<(), Timeout> {
    if expired() {
        Err(Timeout)
    } else {
        Ok(())
    }
}

/// Error returned by budget-aware operations that ran out of time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeout;

impl std::fmt::Display for Timeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("time budget exhausted")
    }
}

impl std::error::Error for Timeout {}

/// Calls `expired()` only every `every` ticks, so hot loops stay cheap.
pub struct Ticker {
    n: u32,
    every: u32,
}

impl Ticker {
    pub fn new(every: u32) -> Ticker {
        Ticker {
            n: 0,
            every: every.max(1),
        }
    }
    #[inline]
    pub fn tick(&mut self) -> Result<(), Timeout> {
        self.tick_n(1)
    }
    /// Tick by `n` units of work (e.g. bytes scanned in one step).
    #[inline]
    pub fn tick_n(&mut self, n: u32) -> Result<(), Timeout> {
        self.n = self.n.saturating_add(n);
        if self.n >= self.every {
            self.n = 0;
            if expired() {
                return Err(Timeout);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn deadlines_nest_and_restore() {
        assert!(!expired());
        {
            let _g = enter(Some(Instant::now() - Duration::from_millis(1)));
            assert!(expired());
            {
                let _h = enter(None);
                assert!(!expired());
            }
            assert!(expired());
        }
        assert!(!expired());
    }
}
