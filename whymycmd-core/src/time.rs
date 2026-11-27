//! Millisecond time helpers. No wall-clock dependencies beyond `std`.

use crate::Ms;
use std::time::{SystemTime, UNIX_EPOCH};

/// Current Unix time in milliseconds (0 if the system clock is before the epoch).
pub fn now_ms() -> Ms {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as Ms)
        .unwrap_or(0)
}

pub fn secs_to_ms(seconds: i64) -> Ms {
    seconds.saturating_mul(1_000)
}

pub fn ms_to_secs(ms: Ms) -> i64 {
    ms / 1_000
}

pub fn unix_ms(seconds: i64, nanos: u32) -> Ms {
    secs_to_ms(seconds).saturating_add((nanos / 1_000_000) as Ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions() {
        assert_eq!(secs_to_ms(2), 2000);
        assert_eq!(ms_to_secs(2500), 2);
        assert_eq!(unix_ms(2, 1_234_567_890), 3234);
        assert!(now_ms() > 1_000_000_000_000);
    }
}
