//! UTC instants and the on-disk timestamp conventions shared by all clients.

pub use jiff::SignedDuration as Duration;
use jiff::{Timestamp, civil, tz::Offset};
use std::{fmt, ops, time::SystemTime};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(transparent)]
pub struct Utc(Timestamp);

impl Utc {
    pub const MIN: Self = Self(Timestamp::MIN);
    pub const MAX: Self = Self(Timestamp::MAX);

    pub fn now() -> Self {
        Self(Timestamp::now())
    }

    pub fn from_timestamp(seconds: i64, nanos: u32) -> Option<Self> {
        if nanos >= 1_000_000_000 {
            return None;
        }
        Timestamp::new(seconds, nanos as i32).ok().map(Self)
    }

    pub fn from_nanos(nanos: i128) -> Option<Self> {
        Timestamp::from_nanosecond(nanos).ok().map(Self)
    }

    // Jiff also recognizes extended Temporal syntax. Evidence must carry only
    // an explicit RFC 3339 offset, without calendar or time zone annotations.
    pub fn parse_from_rfc3339(text: &str) -> Result<Self, &'static str> {
        let bytes = text.as_bytes();
        let has_zone = text.ends_with(['Z', 'z'])
            || (bytes.len() >= 25
                && matches!(bytes[bytes.len() - 6], b'+' | b'-')
                && bytes[bytes.len() - 3] == b':');
        if !has_zone
            || !matches!(bytes.get(10), Some(b'T' | b't' | b' '))
            || bytes.get(13) != Some(&b':')
            || bytes.get(16) != Some(&b':')
            || bytes
                .get(19)
                .is_none_or(|b| !matches!(b, b'.' | b'+' | b'-' | b'Z' | b'z'))
            || text.contains(['[', ']', ','])
        {
            return Err("invalid UTC timestamp");
        }
        text.parse::<Timestamp>()
            .map(Self)
            .map_err(|_| "invalid UTC timestamp")
    }

    pub fn parse_offset(text: &str, format: &str) -> Result<Self, &'static str> {
        Timestamp::strptime(format, text)
            .map(Self)
            .map_err(|_| "invalid offset date")
    }

    pub fn parse_legacy(text: &str, format: &str) -> Result<Self, &'static str> {
        let dt = civil::DateTime::strptime(format, text).map_err(|_| "invalid legacy date")?;
        Offset::UTC
            .to_timestamp(dt)
            .map(Self)
            .map_err(|_| "date out of range")
    }

    pub fn midnight(text: &str) -> Option<Self> {
        let date = civil::Date::strptime("%Y-%m-%d", text).ok()?;
        Offset::UTC.to_timestamp(date.at(0, 0, 0, 0)).ok().map(Self)
    }

    pub fn year(self) -> i16 {
        Offset::UTC.to_datetime(self.0).year()
    }

    pub fn format(self, format: &str) -> impl fmt::Display + '_ {
        self.0.strftime(format)
    }

    pub fn timestamp(self) -> i64 {
        self.0.as_nanosecond().div_euclid(1_000_000_000) as i64
    }

    pub fn timestamp_subsec_nanos(self) -> u32 {
        self.0.as_nanosecond().rem_euclid(1_000_000_000) as u32
    }

    pub fn timestamp_millis(self) -> i64 {
        self.0.as_nanosecond().div_euclid(1_000_000) as i64
    }

    pub fn timestamp_nanos_opt(self) -> Option<i64> {
        self.0.as_nanosecond().try_into().ok()
    }

    pub fn utc_nanos(self) -> String {
        self.print(9)
    }

    pub fn utc_seconds(self) -> String {
        self.print(0)
    }

    fn print(self, width: u8) -> String {
        let mut text = String::with_capacity(36);
        jiff::fmt::temporal::DateTimePrinter::new()
            .precision(Some(width))
            .print_timestamp(&self.0, &mut text)
            .expect("writing a valid instant to String cannot fail");
        text
    }

    // Persisted fingerprints depend on 0/3/6/9 fractional digits.
    pub fn utc_text(self) -> String {
        let ns = self.timestamp_subsec_nanos();
        let width = if ns == 0 {
            0
        } else if ns.is_multiple_of(1_000_000) {
            3
        } else if ns.is_multiple_of(1_000) {
            6
        } else {
            9
        };
        self.print(width)
    }

    pub fn to_rfc3339(self) -> String {
        let mut text = self.utc_text();
        text.pop();
        text.push_str("+00:00");
        text
    }
}

impl From<SystemTime> for Utc {
    fn from(t: SystemTime) -> Self {
        Self(Timestamp::try_from(t).unwrap_or_else(|_| {
            if t < SystemTime::UNIX_EPOCH {
                Timestamp::MIN
            } else {
                Timestamp::MAX
            }
        }))
    }
}

impl From<Utc> for SystemTime {
    fn from(t: Utc) -> Self {
        t.0.try_into()
            .expect("timestamp outside platform SystemTime range")
    }
}

impl fmt::Display for Utc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl ops::Add<Duration> for Utc {
    type Output = Self;
    fn add(self, d: Duration) -> Self {
        Self(self.0 + d)
    }
}

impl ops::Sub<Duration> for Utc {
    type Output = Self;
    fn sub(self, d: Duration) -> Self {
        Self(self.0 - d)
    }
}

impl ops::Sub for Utc {
    type Output = Duration;
    fn sub(self, rhs: Self) -> Duration {
        self.0 - rhs.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn utc_wire_formats_preserve_precision_and_offsets() {
        let t = Utc::parse_from_rfc3339("1969-12-31T23:59:59.12Z").unwrap();
        assert_eq!(t.timestamp(), -1);
        assert_eq!(t.timestamp_millis(), -880);
        assert_eq!(t.timestamp_subsec_nanos(), 120_000_000);
        assert_eq!(t.utc_nanos(), "1969-12-31T23:59:59.120000000Z");
        assert_eq!(t.utc_seconds(), "1969-12-31T23:59:59Z");
        assert_eq!(t.to_rfc3339(), "1969-12-31T23:59:59.120+00:00");
        assert_eq!(
            t.format("%Y%m%d-%H%M%S%.9f").to_string(),
            "19691231-235959.120000000"
        );
        assert!(Utc::parse_from_rfc3339("2024-01-01T00:00:00Z[UTC]").is_err());
        assert!(Utc::parse_from_rfc3339("2024-01-01T00:00Z").is_err());
        assert_eq!(
            Utc::parse_legacy("2024-02-29T12:13:14.005", "%Y-%m-%dT%H:%M:%S%.f")
                .unwrap()
                .utc_text(),
            "2024-02-29T12:13:14.005Z"
        );
    }
}
