//! Duration / look-back parser shared by `timeline`, `export`, `coverage`,
//! `watch` and `trap`.
//!
//! Accepted forms: `<integer><unit>` with `s`, `m`, `h`, `d`, `w`, or a bare
//! integer meaning hours. Everything else is rejected with a typed reason.

use whymycmd_core::{Language, Ms};

use crate::messages::Msg;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanError {
    Empty,
    Number,
    Unit(char),
    Overflow,
    Negative,
    Decimal,
}

impl SpanError {
    /// Localized, user-facing explanation. Keys come from our own message table.
    pub fn text(self, lang: Language) -> String {
        match self {
            Self::Empty => Msg::ErrSpanEmpty.text(lang).to_string(),
            Self::Number => Msg::ErrSpanNumber.text(lang).to_string(),
            Self::Unit(unit) => format!("{}: '{unit}'", Msg::ErrSpanUnit.text(lang)),
            Self::Overflow => Msg::ErrSpanOverflow.text(lang).to_string(),
            Self::Negative => Msg::ErrSpanNegative.text(lang).to_string(),
            Self::Decimal => Msg::ErrSpanDecimal.text(lang).to_string(),
        }
    }
}

impl std::fmt::Display for SpanError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text(Language::En))
    }
}

impl std::error::Error for SpanError {}

/// Parse a span into milliseconds. A bare number is interpreted as hours.
pub fn parse_span(input: &str) -> Result<Ms, SpanError> {
    let raw = input.trim();
    if raw.is_empty() {
        return Err(SpanError::Empty);
    }
    if raw.starts_with(['-', '+']) {
        return Err(SpanError::Negative);
    }
    if raw.contains('.') || raw.contains(',') {
        return Err(SpanError::Decimal);
    }
    let split = raw.find(|c: char| !c.is_ascii_digit());
    let (number, suffix) = match split {
        Some(index) => (&raw[..index], Some(&raw[index..])),
        None => (raw, None),
    };
    if number.is_empty() {
        return Err(SpanError::Number);
    }
    let value: u64 = number.parse().map_err(|_| SpanError::Overflow)?;
    let multiplier: u64 = match suffix {
        None => 3_600_000, // bare hours
        Some("s" | "S") => 1_000,
        Some("m" | "M") => 60_000,
        Some("h" | "H") => 3_600_000,
        Some("d" | "D") => 86_400_000,
        Some("w" | "W") => 604_800_000,
        Some(rest) => {
            let unit = rest.chars().next().unwrap_or('?');
            return Err(SpanError::Unit(unit));
        }
    };
    let ms = value
        .checked_mul(multiplier)
        .and_then(|v| i64::try_from(v).ok())
        .ok_or(SpanError::Overflow)?;
    if ms == 0 {
        return Err(SpanError::Negative);
    }
    Ok(ms)
}

/// Parse a `timeline` moment: a look-back span or the literal `all`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moment {
    Lookback(Ms),
    All,
}

impl Moment {
    pub fn from_range(now: Ms, input: &str) -> Result<(Ms, Ms), SpanError> {
        if input.eq_ignore_ascii_case("all") {
            return Ok((0, now));
        }
        let span = parse_span(input)?;
        Ok((now.saturating_sub(span), now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_and_bare_hours() {
        assert_eq!(parse_span("90s"), Ok(90_000));
        assert_eq!(parse_span("30m"), Ok(1_800_000));
        assert_eq!(parse_span("6h"), Ok(21_600_000));
        assert_eq!(parse_span("3d"), Ok(259_200_000));
        assert_eq!(parse_span("1w"), Ok(604_800_000));
        assert_eq!(parse_span("8"), Ok(28_800_000));
        assert_eq!(parse_span(" 2M "), Ok(120_000));
    }

    #[test]
    fn clear_errors() {
        assert_eq!(parse_span(""), Err(SpanError::Empty));
        assert_eq!(parse_span("abc"), Err(SpanError::Number));
        assert_eq!(parse_span("10x"), Err(SpanError::Unit('x')));
        assert_eq!(parse_span("-5m"), Err(SpanError::Negative));
        assert_eq!(parse_span("1.5h"), Err(SpanError::Decimal));
        assert_eq!(parse_span("0s"), Err(SpanError::Negative));
        assert_eq!(
            parse_span("999999999999999999999d"),
            Err(SpanError::Overflow)
        );
        assert!(!SpanError::Unit('x').text(Language::Tr).is_empty());
    }

    #[test]
    fn moments() {
        assert_eq!(Moment::from_range(1_000_000, "all"), Ok((0, 1_000_000)));
        assert_eq!(
            Moment::from_range(1_000_000, "10s"),
            Ok((990_000, 1_000_000))
        );
        assert!(Moment::from_range(1_000_000, "yesterday").is_err());
    }
}
