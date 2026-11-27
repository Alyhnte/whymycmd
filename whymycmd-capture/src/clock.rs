//! Wall-clock / monotonic-clock reconciliation.
//!
//! ETW timestamps are `FILETIME` values derived from the system clock. If the
//! system clock jumps while a session is running, raw timestamps can move
//! backwards or far into the future. [`ClockOffset`] tracks the difference
//! between observed wall time and a monotonic tick source and applies a
//! smoothed correction to every decoded event.

use whymycmd_core::Ms;

/// FILETIME epoch offset: 1601-01-01 to 1970-01-01 in 100 ns units.
pub const FILETIME_UNIX_100NS: i64 = 116_444_736_000_000_000;
pub const TICKS_PER_MS: i64 = 10_000;

/// Convert a `FILETIME` (100 ns since 1601) to Unix milliseconds.
pub fn filetime_to_ms(filetime: i64) -> Ms {
    filetime
        .saturating_sub(FILETIME_UNIX_100NS)
        .saturating_div(TICKS_PER_MS)
}

/// Inverse of [`filetime_to_ms`].
pub fn ms_to_filetime(ms: Ms) -> i64 {
    ms.saturating_mul(TICKS_PER_MS)
        .saturating_add(FILETIME_UNIX_100NS)
}

/// Tracks system-clock changes against a monotonic tick counter (both in ms).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClockOffset {
    base_wall: Ms,
    base_ticks: i128,
    offset: Ms,
    big_jump_ms: Ms,
}

impl Default for ClockOffset {
    fn default() -> Self {
        Self::new(whymycmd_core::time::now_ms(), 0)
    }
}

impl ClockOffset {
    /// Start tracking at the supplied wall time and monotonic tick value.
    pub fn new(wall_ms: Ms, ticks_ms: i128) -> Self {
        Self {
            base_wall: wall_ms,
            base_ticks: ticks_ms,
            offset: 0,
            big_jump_ms: 2_000,
        }
    }

    /// Observe the current wall clock and monotonic tick value.
    ///
    /// A jump larger than two seconds replaces the offset outright; smaller
    /// drift is folded in with a 1/8 weighted average to avoid jitter.
    pub fn observe(&mut self, wall_ms: Ms, ticks_ms: i128) {
        let expected = self
            .base_wall
            .saturating_add((ticks_ms.saturating_sub(self.base_ticks)) as Ms);
        let delta = wall_ms.saturating_sub(expected);
        if delta.abs() >= self.big_jump_ms {
            self.offset = delta;
            // Re-anchor so future drift is measured from the new clock era.
            self.base_wall = wall_ms;
            self.base_ticks = ticks_ms;
        } else {
            self.offset = self.offset.saturating_add(delta / 8);
        }
    }

    /// Timestamp corrected onto the monotonic timeline.
    pub fn adjust(&self, stamp: Ms) -> Ms {
        stamp.saturating_sub(self.offset)
    }

    /// Raw offset currently applied (`observed wall - expected wall`).
    pub fn offset(&self) -> Ms {
        self.offset
    }

    /// Forget earlier observations and reset to the given baseline.
    pub fn reset(&mut self, wall_ms: Ms, ticks_ms: i128) {
        *self = Self::new(wall_ms, ticks_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filetime_conversion_round_trip() {
        let unix = 1_700_000_000_123i64;
        let ft = ms_to_filetime(unix);
        assert_eq!(filetime_to_ms(ft), unix);
        assert_eq!(filetime_to_ms(FILETIME_UNIX_100NS), 0);
    }

    #[test]
    fn clock_offset_tracks_large_jump() {
        let mut clock = ClockOffset::new(1_000, 10_000);
        // One second of monotonic time, but wall clock jumped by 90 seconds.
        clock.observe(92_000, 11_000);
        assert_eq!(clock.offset(), 90_000);
        assert_eq!(clock.adjust(92_000), 2_000);
        // After re-anchoring, normal progress does not change the offset.
        clock.observe(92_250, 11_250);
        assert_eq!(clock.offset(), 90_000);
    }

    #[test]
    fn clock_offset_smooths_small_drift() {
        let mut clock = ClockOffset::new(0, 0);
        // Wall clock is 64 ms behind the monotonic timeline.
        clock.observe(36, 100);
        assert_eq!(clock.offset(), -8);
        // A second observation of the same drift converges another eighth.
        clock.observe(136, 200);
        assert_eq!(clock.offset(), -16);
        assert_eq!(clock.adjust(1_000), 1_016);
    }

    #[test]
    fn clock_offset_reset_clears_correction() {
        let mut clock = ClockOffset::new(0, 0);
        clock.observe(10_000, 100);
        assert_ne!(clock.offset(), 0);
        clock.reset(10_000, 100);
        assert_eq!(clock.offset(), 0);
    }
}
