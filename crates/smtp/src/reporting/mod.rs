/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 */

use common::config::smtp::report::AggregateFrequency;
use compact_str::CompactString;
use mail_parser::DateTime;
use std::time::SystemTime;
use trc::OutgoingReportEvent;
use utils::sanitize_email;

pub mod aggregate;
pub mod analysis;
pub mod dkim;
pub mod dmarc;
pub mod inbound;
pub mod index;
pub mod mdn;
pub mod scheduler;
pub mod send;
pub mod spf;
pub mod tls;

/// Spread applied to periodic reports, unchanged from upstream: up to three hours.
pub const DEFAULT_SEND_SPREAD_SECS: u64 = 3 * 60 * 60;

/// Upper bound of the randomized delay applied to a compiled aggregate report
/// before it is handed to the outbound queue, given the length of the window it
/// covers.
///
/// The delay exists to spread report bursts across receivers, which is only
/// coherent while several senders share a window. A sub-hourly window aggregates
/// too few senders for a burst to form, and is only ever configured because
/// somebody is waiting on the report, so no delay is applied there. Windows of an
/// hour or more keep the upstream three-hour spread unchanged.
pub fn send_spread_secs(window_secs: u64) -> u64 {
    if window_secs < 3600 {
        0
    } else {
        DEFAULT_SEND_SPREAD_SECS
    }
}

#[cfg(test)]
mod minutely_tests {
    use super::{AggregateTimestamp, DEFAULT_SEND_SPREAD_SECS, send_spread_secs};
    use common::config::smtp::report::AggregateFrequency;
    use mail_parser::DateTime;

    #[test]
    fn sub_hourly_windows_are_not_spread() {
        // 0 is also what keeps `random_range(0..spread)` out of an empty range.
        assert_eq!(send_spread_secs(60), 0);
        assert_eq!(send_spread_secs(3599), 0);
        assert_eq!(send_spread_secs(3600), DEFAULT_SEND_SPREAD_SECS);
        assert_eq!(send_spread_secs(86400), DEFAULT_SEND_SPREAD_SECS);
    }

    #[test]
    fn minutely_window_starts_on_the_minute() {
        let at = |s: &str| DateTime::parse_rfc3339(s).unwrap();
        assert_eq!(
            AggregateFrequency::Minutely.to_timestamp_(at("2023-01-24T09:10:40Z")),
            at("2023-01-24T09:10:00Z").to_timestamp() as u64
        );
        assert_eq!(AggregateFrequency::Minutely.as_secs(), 60);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReportAddress<'x>(&'x str);

impl<'x> ReportAddress<'x> {
    const MAX_LOCAL_PART_LEN: usize = 64;
    const MAX_DOMAIN_LEN: usize = 255;
    const MAX_PATH_LEN: usize = 256;
    const PATH_PUNCTUATION_LEN: usize = 2;

    pub fn parse(address: &'x str) -> Option<Self> {
        let (local_part, domain) = address.rsplit_once('@')?;
        (local_part.len() <= ReportAddress::MAX_LOCAL_PART_LEN
            && domain.len() <= ReportAddress::MAX_DOMAIN_LEN
            && address.len() + ReportAddress::PATH_PUNCTUATION_LEN <= ReportAddress::MAX_PATH_LEN
            && !address
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
            && sanitize_email(address).is_some())
        .then_some(ReportAddress(address))
    }

    pub fn checked(address: &'x str, session_id: u64) -> Option<Self> {
        let parsed = ReportAddress::parse(address);
        if parsed.is_none() {
            trc::event!(
                OutgoingReport(OutgoingReportEvent::UnauthorizedReportingAddress),
                SpanId = session_id,
                Url = CompactString::from(address),
                Details = "Invalid reporting address",
            );
        }
        parsed
    }

    #[inline]
    pub fn as_str(&self) -> &'x str {
        self.0
    }
}

pub trait AggregateTimestamp {
    fn to_timestamp(&self) -> u64;
    fn to_timestamp_(&self, dt: DateTime) -> u64;
    fn as_secs(&self) -> u64;
    fn due(&self) -> u64;
}

impl AggregateTimestamp for AggregateFrequency {
    fn to_timestamp(&self) -> u64 {
        self.to_timestamp_(DateTime::from_timestamp(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()) as i64,
        ))
    }

    fn to_timestamp_(&self, mut dt: DateTime) -> u64 {
        (match self {
            AggregateFrequency::Minutely => {
                dt.second = 0;
                dt.to_timestamp()
            }
            AggregateFrequency::Hourly => {
                dt.minute = 0;
                dt.second = 0;
                dt.to_timestamp()
            }
            AggregateFrequency::Daily => {
                dt.hour = 0;
                dt.minute = 0;
                dt.second = 0;
                dt.to_timestamp()
            }
            AggregateFrequency::Weekly => {
                let dow = dt.day_of_week();
                dt.hour = 0;
                dt.minute = 0;
                dt.second = 0;
                dt.to_timestamp() - (86400 * dow as i64)
            }
            AggregateFrequency::Never => dt.to_timestamp(),
        }) as u64
    }

    fn as_secs(&self) -> u64 {
        match self {
            AggregateFrequency::Minutely => 60,
            AggregateFrequency::Hourly => 3600,
            AggregateFrequency::Daily => 86400,
            AggregateFrequency::Weekly => 7 * 86400,
            AggregateFrequency::Never => 0,
        }
    }

    fn due(&self) -> u64 {
        self.to_timestamp() + self.as_secs()
    }
}

#[cfg(all(test, stalwart_tests))]
#[rustfmt::skip]
#[path = "../../../../../stalwart-tests/unit/smtp/src/reporting/tests.rs"]
mod tests;
