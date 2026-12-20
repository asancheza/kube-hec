use crate::config::Metadata;
use anyhow::{Context, Result, ensure};
use chrono::{DateTime, NaiveDate};
use regex::Regex;
use serde::Serialize;
use std::{borrow::Cow, collections::BTreeMap};

#[derive(Debug)]
pub struct Record<'a> {
    pub timestamp: &'a str,
    pub stream: &'a str,
    pub partial: bool,
    pub tag: &'a str,
    pub message: &'a str,
}

pub fn parse_cri(line: &str) -> Result<Record<'_>> {
    let mut parts = line.splitn(4, ' ');
    let timestamp = parts.next().context("CRI timestamp missing")?;
    let stream = parts.next().context("CRI stream missing")?;
    let tag = parts.next().context("CRI tag missing")?;
    let message = parts.next().context("CRI message missing")?;
    ensure!(
        stream == "stdout" || stream == "stderr",
        "unsupported CRI stream"
    );
    let tag = tag.split(':').next().context("CRI tag missing")?;
    ensure!(matches!(tag, "P" | "F" | "E"), "unsupported CRI tag");
    Ok(Record {
        timestamp,
        stream,
        partial: tag == "P",
        tag,
        message,
    })
}

pub struct Pipeline {
    metadata: Metadata,
    include: Regex,
    payment_cards: Regex,
    header: Vec<u8>,
    fields_prefix: Vec<u8>,
    source: Vec<u8>,
    normal_type: Vec<u8>,
    access_type: Vec<u8>,
}

#[derive(Serialize)]
struct Header<'a> {
    index: &'a str,
    host: &'a str,
}

impl Pipeline {
    pub fn new(metadata: Metadata, include: &str) -> Result<Self> {
        let mut header = serde_json::to_vec(&Header {
            index: &metadata.index,
            host: &metadata.host,
        })?;
        header.pop();
        header[0] = b',';
        let fields: BTreeMap<_, _> = metadata
            .fields
            .iter()
            .filter(|(key, _)| !matches!(key.as_str(), "stream" | "tag" | "file_path"))
            .collect();
        let mut fields_prefix = serde_json::to_vec(&fields)?;
        fields_prefix.pop();
        if !fields.is_empty() {
            fields_prefix.push(b',');
        }
        let access_sourcetype = format!("{}-access-log", metadata.sourcetype);
        Ok(Self {
            header,
            fields_prefix,
            source: serde_json::to_vec(&metadata.source)?,
            normal_type: serde_json::to_vec(&metadata.sourcetype)?,
            access_type: serde_json::to_vec(&access_sourcetype)?,
            metadata,
            include: Regex::new(include).context("invalid include regex")?,
            payment_cards: Regex::new(r"[2-6][0-9](?:[ -]?[0-9]){11,17}")?,
        })
    }

    pub fn encode(
        &self,
        timestamp: &str,
        stream: &str,
        message: &str,
        file_path: &str,
    ) -> Result<Option<Vec<u8>>> {
        let mut output = Vec::new();
        Ok(self
            .encode_into(timestamp, stream, message, file_path, &mut output)?
            .then_some(output))
    }

    pub fn encode_into(
        &self,
        timestamp: &str,
        stream: &str,
        message: &str,
        file_path: &str,
        output: &mut Vec<u8>,
    ) -> Result<bool> {
        self.encode_record_into(timestamp, stream, "F", message, file_path, output)
    }

    pub fn encode_record_into(
        &self,
        timestamp: &str,
        stream: &str,
        tag: &str,
        message: &str,
        file_path: &str,
        output: &mut Vec<u8>,
    ) -> Result<bool> {
        output.clear();
        let access_log = message.contains("response_flags");
        if message.trim().is_empty() || (!access_log && !self.include.is_match(message)) {
            return Ok(false);
        }
        let time = Self::parse_timestamp(timestamp)?;
        let message = self.redact(message);
        let sourcetype = if access_log {
            &self.access_type
        } else {
            &self.normal_type
        };
        // Cached fragments are produced by serde, never by inserting unescaped metadata.
        output.extend_from_slice(b"{\"time\":");
        serde_json::to_writer(&mut *output, &time)?;
        output.extend_from_slice(b",\"event\":");
        serde_json::to_writer(&mut *output, &message)?;
        output.extend_from_slice(&self.header);
        output.extend_from_slice(b",\"source\":");
        if self.metadata.source.is_empty() {
            serde_json::to_writer(&mut *output, file_path)?;
        } else {
            output.extend_from_slice(&self.source);
        }
        output.extend_from_slice(b",\"sourcetype\":");
        output.extend_from_slice(sourcetype);
        output.extend_from_slice(b",\"fields\":");
        output.extend_from_slice(&self.fields_prefix);
        output.extend_from_slice(b"\"stream\":");
        serde_json::to_writer(&mut *output, stream)?;
        output.extend_from_slice(b",\"tag\":");
        serde_json::to_writer(&mut *output, tag)?;
        output.extend_from_slice(b",\"file_path\":");
        serde_json::to_writer(&mut *output, file_path)?;
        output.extend_from_slice(b"}}");
        Ok(true)
    }

    pub fn parse_timestamp(timestamp: &str) -> Result<f64> {
        if let Some(value) = Self::utc_timestamp(timestamp.as_bytes()) {
            return Ok(value);
        }
        let time = DateTime::parse_from_rfc3339(timestamp).context("invalid CRI timestamp")?;
        Ok(time.timestamp() as f64 + f64::from(time.timestamp_subsec_nanos()) / 1e9)
    }

    fn utc_timestamp(bytes: &[u8]) -> Option<f64> {
        if !(20..=30).contains(&bytes.len())
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
            || bytes.last() != Some(&b'Z')
        {
            return None;
        }
        fn digits(bytes: &[u8]) -> Option<u32> {
            bytes.iter().try_fold(0, |value, &byte| {
                byte.is_ascii_digit()
                    .then(|| value * 10 + u32::from(byte - b'0'))
            })
        }
        let date = NaiveDate::from_ymd_opt(
            digits(&bytes[..4])? as i32,
            digits(&bytes[5..7])?,
            digits(&bytes[8..10])?,
        )?;
        let time = date.and_hms_opt(
            digits(&bytes[11..13])?,
            digits(&bytes[14..16])?,
            digits(&bytes[17..19])?,
        )?;
        let nanos = if bytes.len() == 20 {
            0
        } else {
            if bytes[19] != b'.' || bytes.len() < 22 {
                return None;
            }
            let fraction = &bytes[20..bytes.len() - 1];
            digits(fraction)? * 10u32.pow(9 - fraction.len() as u32)
        };
        Some(time.and_utc().timestamp() as f64 + f64::from(nanos) / 1e9)
    }

    pub fn redact<'a>(&self, message: &'a str) -> Cow<'a, str> {
        let mut result = None;
        let mut last = 0;
        for candidate in self.payment_cards.find_iter(message) {
            let before = message[..candidate.start()].chars().next_back();
            let after = message[candidate.end()..].chars().next();
            let boundary = |c: char| !c.is_alphanumeric() && c != '.' && c != '-';
            if before.is_none_or(boundary)
                && after.is_none_or(boundary)
                && luhn_valid(candidate.as_str())
            {
                let output = result.get_or_insert_with(String::new);
                output.push_str(&message[last..candidate.start()]);
                output.push_str("<POSSIBLE_CREDIT_CARD_NUMBER>");
                last = candidate.end();
            }
        }
        match result {
            Some(mut output) => {
                output.push_str(&message[last..]);
                Cow::Owned(output)
            }
            None => Cow::Borrowed(message),
        }
    }
}

fn luhn_valid(candidate: &str) -> bool {
    if !(13..=19).contains(&candidate.bytes().filter(u8::is_ascii_digit).count()) {
        return false;
    }
    let sum: u32 = candidate
        .bytes()
        .filter(u8::is_ascii_digit)
        .rev()
        .enumerate()
        .map(|(i, digit)| {
            let digit = digit - b'0';
            let value = if i % 2 == 1 { digit * 2 } else { digit };
            u32::from(if value > 9 { value - 9 } else { value })
        })
        .sum();
    sum.is_multiple_of(10)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pipeline(include: &str) -> Pipeline {
        Pipeline::new(
            Metadata {
                index: "test".into(),
                sourcetype: "pod".into(),
                host: "node".into(),
                source: "application".into(),
                fields: BTreeMap::from([("namespace".into(), "sample".into())]),
            },
            include,
        )
        .unwrap()
    }

    #[test]
    fn cri_preserves_spaces_and_checks_stream_and_tag() {
        let record = parse_cri("2026-01-01T00:00:00Z stdout P hello  world").unwrap();
        assert!(record.partial);
        assert_eq!(record.message, "hello  world");
        assert!(parse_cri("2026-01-01T00:00:00Z unknown F hello").is_err());
        assert!(parse_cri("2026-01-01T00:00:00Z stdout X hello").is_err());
    }

    #[test]
    fn optimized_timestamps_preserve_rfc3339_semantics_and_reject_invalid_dates() {
        let valid = [
            "2026-01-01T00:00:00Z",
            "2026-01-01T00:00:00.1Z",
            "2026-01-01T00:00:00.123456789Z",
            "2024-02-29T23:59:59.999999999Z",
            "1969-12-31T23:59:59.000000001Z",
            "0000-01-01T00:00:00Z",
            "2026-01-01T03:30:00.123456789+03:30",
            "2026-01-01T00:00:00.123456789-05:00",
            "2016-12-31T23:59:60Z",
            "2026-01-01t00:00:00z",
            "2026-01-01T00:00:00.123456789123Z",
        ];
        for timestamp in valid {
            let parsed = DateTime::parse_from_rfc3339(timestamp).unwrap();
            let expected =
                parsed.timestamp() as f64 + f64::from(parsed.timestamp_subsec_nanos()) / 1e9;
            assert_eq!(
                Pipeline::parse_timestamp(timestamp).unwrap(),
                expected,
                "{timestamp}"
            );
        }
        for timestamp in [
            "2026-02-29T00:00:00Z",
            "2026-01-01T24:00:00Z",
            "2026-01-01T00:00:00.Z",
            "2026-01-01T00:00:00.abcZ",
            "not a timestamp",
        ] {
            assert!(Pipeline::parse_timestamp(timestamp).is_err(), "{timestamp}");
        }
    }

    #[test]
    fn cached_metadata_escapes_values_preserves_json_text_and_final_cri_tag() {
        let metadata = Metadata {
            index: "index\"\\\n".into(),
            host: "node\"".into(),
            source: "source\\\n".into(),
            sourcetype: "pod\"".into(),
            fields: BTreeMap::from([
                ("namespace".into(), "quoted\"\\\n日本".into()),
                ("stream".into(), "cannot-override".into()),
            ]),
        };
        let pipeline = Pipeline::new(metadata.clone(), ".*").unwrap();
        let mut output = Vec::new();
        let message = r#"{"time":"bad","host":"override","message":"hello"}"#;
        pipeline
            .encode_record_into(
                "2026-01-01T00:00:00Z",
                "stderr",
                "E",
                message,
                "/logs/\".log",
                &mut output,
            )
            .unwrap();
        let event: serde_json::Value = serde_json::from_slice(&output).unwrap();
        assert_eq!(event["event"], message);
        assert_eq!(event["index"], metadata.index);
        assert_eq!(event["host"], metadata.host);
        assert_eq!(event["source"], metadata.source);
        assert_eq!(event["fields"]["namespace"], metadata.fields["namespace"]);
        assert_eq!(event["fields"]["stream"], "stderr");
        assert_eq!(event["fields"]["tag"], "E");
        assert_eq!(event["fields"]["file_path"], "/logs/\".log");
        let mut empty = metadata;
        empty.fields.clear();
        empty.source.clear();
        let encoded = Pipeline::new(empty, ".*")
            .unwrap()
            .encode("2026-01-01T00:00:00Z", "stdout", "plain", "/fallback")
            .unwrap()
            .unwrap();
        let event: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(event["source"], "/fallback");
        assert_eq!(event["fields"].as_object().unwrap().len(), 3);
    }

    #[test]
    fn hec_shape_time_metadata_and_routing() {
        let mut pipeline = pipeline("^selected");
        for key in ["stream", "tag", "file_path"] {
            pipeline
                .metadata
                .fields
                .insert(key.into(), "must-not-override".into());
        }
        let event = pipeline
            .encode(
                "2026-01-01T01:00:00.123456789+01:00",
                "stderr",
                r#"{"response_flags":"-","index":"must-not-override"}"#,
                "/logs/app.log",
            )
            .unwrap()
            .unwrap();
        let event: serde_json::Value = serde_json::from_slice(&event).unwrap();
        assert_eq!(event["index"], "test");
        assert_eq!(event["sourcetype"], "pod-access-log");
        assert_eq!(event["fields"]["stream"], "stderr");
        assert_eq!(event["fields"]["namespace"], "sample");
        assert_eq!(event["fields"]["tag"], "F");
        assert_eq!(event["fields"]["file_path"], "/logs/app.log");
        assert!((event["time"].as_f64().unwrap() - 1767225600.1234567).abs() < 1e-6);
        assert!(pipeline.encode("bad", "stdout", "selected", "x").is_err());
        assert!(
            pipeline
                .encode("bad", "stdout", " ", "x")
                .unwrap()
                .is_none()
        );
        assert!(
            pipeline
                .encode("bad", "stdout", "excluded", "x")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn redacts_synthetic_luhn_numbers_without_corrupting_identifiers() {
        let pipeline = pipeline(".*");
        assert_eq!(
            pipeline.redact("card=4242 4242 4242 4242; other=5555-5555-5555-4444"),
            "card=<POSSIBLE_CREDIT_CARD_NUMBER>; other=<POSSIBLE_CREDIT_CARD_NUMBER>"
        );
        for text in [
            "id4242424242424242",
            "4242424242424243",
            "123.4242424242424242",
        ] {
            assert_eq!(pipeline.redact(text), text);
        }
    }

    #[test]
    fn reused_encoding_buffer_does_not_keep_previous_or_filtered_events() {
        let pipeline = pipeline("^selected");
        let mut output = Vec::new();
        for message in ["selected first", "selected second"] {
            assert!(
                pipeline
                    .encode_into("2026-01-01T00:00:00Z", "stdout", message, "x", &mut output)
                    .unwrap()
            );
            let event: serde_json::Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(event["event"], message);
        }
        assert!(
            !pipeline
                .encode_into(
                    "2026-01-01T00:00:00Z",
                    "stdout",
                    "excluded",
                    "x",
                    &mut output
                )
                .unwrap()
        );
        assert!(output.is_empty());
    }
}
