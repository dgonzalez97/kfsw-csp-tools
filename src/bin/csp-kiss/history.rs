use super::*;
use serde_json::json;

#[derive(clap::Args)]
pub struct Args {
    #[arg(long, value_parser = clap::value_parser!(u16).range(0..16383))]
    pub node: u16,
    /// Most recent records to consider, before applying the severity filter.
    #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u16).range(1..=32))]
    count: u16,
    /// 0 debug, 1 info, 2 warning, 3 error.
    #[arg(long, default_value_t = 0, value_parser = clap::value_parser!(u8).range(0..=3))]
    min_level: u8,
    #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u8).range(1..=63))]
    port: u8,
    /// Create a new JSONL capture; otherwise write to stdout.
    #[arg(long)]
    output: Option<PathBuf>,
}

/// Wire version 2, as in kfsw-services/src/log_remote.c. A request is version,
/// stream, minimum level, count and nonce. Every reply starts with the version,
/// a type and the nonce. Integers are big-endian.
const VERSION: u8 = 2;
const STREAM_LOG: u8 = 0;
const HEADER: usize = 10;
const START: usize = HEADER + 24 + 1;
const RECORD: usize = HEADER + 20;
const END: usize = HEADER + 3;
/// Longest text or package, its CRC included.
const DATA_MAX: usize = 190;
const FLAG_TRUNCATED: u8 = 1;
const FLAG_PACKAGE: u8 = 2;
const FLAG_TEXT_CRC: u8 = 4;

#[derive(Default)]
struct Capture {
    window: Option<(u64, u64)>,
    previous: u64,
    received: u16,
    undecoded: u16,
    end: Option<(u8, u16)>,
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn request(minimum: u8, count: u16, nonce: [u8; 8]) -> [u8; 13] {
    let mut payload = [0u8; 13];
    payload[0] = VERSION;
    payload[1] = STREAM_LOG;
    payload[2] = minimum;
    payload[3..5].copy_from_slice(&count.to_be_bytes());
    payload[5..].copy_from_slice(&nonce);
    payload
}

/// False for a reply to another read, or from another version.
fn is_ours(body: &[u8], nonce: [u8; 8]) -> bool {
    body.len() >= HEADER && body[0] == VERSION && body[2..HEADER] == nonce
}

fn status_name(status: u8) -> &'static str {
    match status {
        0 => "complete",
        1 => "changed",
        2 => "no_buffer",
        3 => "not_served",
        _ => "unknown",
    }
}

impl Capture {
    /// Take one reply that is_ours() let through.
    fn accept(&mut self, body: &[u8], count: u16, minimum: u8) -> Result<serde_json::Value> {
        ensure!(self.end.is_none(), "log reply after the end");
        match body[1] {
            0 => self.start(body),
            1 => self.record(body, count, minimum),
            2 => self.finish(body),
            _ => anyhow::bail!("unknown log reply type"),
        }
    }

    fn start(&mut self, body: &[u8]) -> Result<serde_json::Value> {
        ensure!(
            self.window.is_none() && body.len() == START,
            "invalid log start"
        );
        let format = match body[10] {
            0 => "text",
            1 => "dictionary",
            _ => anyhow::bail!("unknown log format"),
        };
        let first = u64_at(body, 11);
        let end = u64_at(body, 19);
        // Kept evidence may be far older than the rest, so the span says
        // nothing about the number of records.
        ensure!(first > 0 && end >= first, "invalid log window");
        self.window = Some((first, end));
        self.previous = first - 1;
        Ok(
            json!({"kind":"start", "format":format, "first":first, "end":end,
            "overwritten":u64_at(body, 27)}),
        )
    }

    fn record(&mut self, body: &[u8], count: u16, minimum: u8) -> Result<serde_json::Value> {
        let (first, end) = self.window.context("log record before start")?;
        ensure!(body.len() >= RECORD, "invalid log record length");
        let severity = body[27];
        let flags = body[28];
        ensure!(
            severity >= minimum
                && severity <= 3
                && flags & !(FLAG_TRUNCATED | FLAG_PACKAGE | FLAG_TEXT_CRC) == 0
                && (flags & FLAG_TEXT_CRC == 0 || flags & FLAG_PACKAGE != 0),
            "invalid log metadata"
        );
        let crc_size = if flags & FLAG_TEXT_CRC != 0 { 4 } else { 0 };
        let size = usize::from(body[29]);
        ensure!(
            size + crc_size <= DATA_MAX && body.len() == RECORD + size + crc_size,
            "invalid log record length"
        );
        let (data, crc) = body[RECORD..].split_at(size);
        let sequence = u64_at(body, 10);
        ensure!(
            sequence >= first && sequence < end && sequence > self.previous,
            "duplicate or unordered log record"
        );
        ensure!(
            self.received < count,
            "more log records than were asked for"
        );
        self.previous = sequence;
        self.received += 1;
        let mut value = json!({"kind":"log", "sequence":sequence, "uptime_ms":u64_at(body, 18),
            "module":body[26], "severity":severity, "truncated":flags & FLAG_TRUNCATED != 0});
        if flags & FLAG_PACKAGE != 0 {
            // The format string stays in the image, so without its ELF there is no text.
            self.undecoded += 1;
            value["decoded"] = json!(false);
            value["text"] = json!(null);
            value["package_hex"] = json!(hex(data));
            value["text_crc32"] = if crc.is_empty() {
                json!(null)
            } else {
                json!(hex(crc))
            };
        } else {
            value["decoded"] = json!(true);
            value["text"] = json!(String::from_utf8_lossy(data));
            value["text_hex"] = json!(hex(data));
        }
        Ok(value)
    }

    fn finish(&mut self, body: &[u8]) -> Result<serde_json::Value> {
        ensure!(self.window.is_some(), "log end before start");
        ensure!(body.len() == END, "invalid log end");
        let status = body[10];
        let sent = u16::from_be_bytes([body[11], body[12]]);
        self.end = Some((status, sent));
        Ok(
            json!({"kind":"end", "status":status, "status_name":status_name(status),
            "sent":sent, "received":self.received, "undecoded":self.undecoded,
            "complete":self.result().is_ok()}),
        )
    }

    /// Whether the finished read delivered everything the node chose to send.
    fn result(&self) -> Result<()> {
        let (status, sent) = self.end.context("no log end")?;
        match status {
            0 => {}
            1 => anyhow::bail!("the log changed during the read; partial records retained"),
            2 => anyhow::bail!("the node ran out of buffers; partial records retained"),
            3 => anyhow::bail!("the node does not serve this log"),
            _ => anyhow::bail!("unknown log end status {status}; partial records retained"),
        }
        ensure!(
            sent == self.received,
            "{} of {sent} log records arrived; partial records retained",
            self.received
        );
        Ok(())
    }
}

pub fn run(
    port: &mut dyn SerialPort,
    decoder: &mut Decoder,
    source: u16,
    timeout: Duration,
    args: Args,
) -> Result<()> {
    let mut output = output_file(&args.output)?;
    let nonce = (SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos() as u64).to_be_bytes();
    let payload = request(args.min_level, args.count, nonce);
    let query = Packet::request(source, args.node, 40, args.port, &payload)?;
    let deadline = Instant::now() + timeout;
    port.set_timeout(timeout)?;
    port.write_all(&query.encode())?;
    port.flush()?;
    let mut capture = Capture::default();
    while let Some(reply) = receive_reply(port, decoder, &query, deadline)? {
        let body = reply.payload();
        if !is_ours(body, nonce) {
            continue;
        }
        let mut value = capture.accept(body, args.count, args.min_level)?;
        value["version"] = json!(VERSION);
        value["node"] = json!(args.node);
        json_line(&mut *output, &value)?;
        if capture.end.is_some() {
            if capture.undecoded != 0 {
                eprintln!(
                    "{} records are packages and need the ELF of the node's image",
                    capture.undecoded
                );
            }
            return capture.result();
        }
    }
    ensure!(
        capture.window.is_some(),
        "no log reply before timeout; the node may not serve logs on port {} with wire version {VERSION}",
        args.port
    );
    anyhow::bail!("log capture timeout before completion; partial records retained")
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    fn header(kind: u8) -> Vec<u8> {
        let mut bytes = vec![VERSION, kind];
        bytes.extend(NONCE);
        bytes
    }

    fn start(format: u8, first: u64, end: u64, overwritten: u64) -> Vec<u8> {
        let mut bytes = header(0);
        bytes.push(format);
        for value in [first, end, overwritten] {
            bytes.extend(value.to_be_bytes());
        }
        bytes
    }

    fn record(sequence: u64, flags: u8, data: &[u8], crc: &[u8]) -> Vec<u8> {
        let mut bytes = header(1);
        bytes.extend(sequence.to_be_bytes());
        bytes.extend(55u64.to_be_bytes());
        bytes.extend([7, 2, flags, data.len() as u8]);
        bytes.extend(data);
        bytes.extend(crc);
        bytes
    }

    fn end(status: u8, sent: u16) -> Vec<u8> {
        let mut bytes = header(2);
        bytes.push(status);
        bytes.extend(sent.to_be_bytes());
        bytes
    }

    fn started(format: u8) -> Capture {
        let mut capture = Capture::default();
        capture.accept(&start(format, 1, 3, 0), 32, 0).unwrap();
        capture
    }

    #[test]
    fn request_layout() {
        assert_eq!(
            request(3, 0x0120, NONCE),
            [2, 0, 3, 1, 0x20, 1, 2, 3, 4, 5, 6, 7, 8]
        );
    }

    #[test]
    fn only_this_version_and_nonce_are_ours() {
        let reply = end(0, 0);
        assert!(is_ours(&reply, NONCE));
        assert!(!is_ours(&reply, [0; 8]));
        assert!(!is_ours(&reply[..9], NONCE));
        assert!(!is_ours(&[], NONCE));
        let mut old = reply;
        old[0] = 1;
        assert!(!is_ours(&old, NONCE));
    }

    #[test]
    fn text_records_and_completion() {
        let mut capture = Capture::default();
        assert!(capture.accept(&record(1, 0, b"x", &[]), 32, 0).is_err());
        assert!(capture.accept(&end(0, 0), 32, 0).is_err());
        let value = capture.accept(&start(0, 1, 3, 9), 32, 0).unwrap();
        assert_eq!(value["format"], "text");
        assert_eq!(value["overwritten"], 9);
        assert!(capture.accept(&start(0, 1, 3, 0), 32, 0).is_err());
        let value = capture.accept(&record(1, 1, b"a\xff", &[]), 32, 0).unwrap();
        assert_eq!(value["sequence"], 1);
        assert_eq!(value["uptime_ms"], 55);
        assert_eq!(value["module"], 7);
        assert_eq!(value["severity"], 2);
        assert_eq!(value["truncated"], true);
        assert_eq!(value["decoded"], true);
        assert_eq!(value["text"], "a\u{fffd}");
        assert_eq!(value["text_hex"], "61ff");
        assert!(capture.accept(&record(1, 0, b"x", &[]), 32, 0).is_err());
        assert!(capture.accept(&record(3, 0, b"x", &[]), 32, 0).is_err());
        let value = capture.accept(&end(0, 1), 32, 0).unwrap();
        assert_eq!(value["complete"], true);
        assert!(capture.result().is_ok());
        assert!(capture.accept(&end(0, 1), 32, 0).is_err());
    }

    #[test]
    fn packages_are_never_shown_as_text() {
        let mut capture = started(1);
        let value = capture
            .accept(&record(1, 6, b"text", &[0xde, 0xad, 0, 1]), 32, 0)
            .unwrap();
        assert_eq!(value["decoded"], false);
        assert!(value["text"].is_null());
        assert!(value.get("text_hex").is_none());
        assert_eq!(value["package_hex"], "74657874");
        assert_eq!(value["text_crc32"], "dead0001");
        // An older node sends no CRC.
        let value = capture.accept(&record(2, 2, b"text", &[]), 32, 0).unwrap();
        assert_eq!(value["package_hex"], "74657874");
        assert!(value["text_crc32"].is_null());
        let value = capture.accept(&end(0, 2), 32, 0).unwrap();
        assert_eq!(value["undecoded"], 2);
        assert_eq!(value["complete"], true);
    }

    #[test]
    fn dictionary_reads_may_hold_text_records() {
        let mut capture = started(1);
        let value = capture.accept(&record(1, 0, b"x", &[]), 32, 0).unwrap();
        assert_eq!(value["text"], "x");
    }

    #[test]
    fn malformed_replies_are_refused() {
        for body in [
            record(1, 0, b"xy", &[])[..RECORD + 1].to_vec(),
            record(1, 0, b"x", &[0]),
            record(1, 0, b"", &[])[..RECORD - 1].to_vec(),
            record(1, 4, b"x", &[0; 4]),
            record(1, 6, b"x", &[0; 3]),
            record(1, 6, &[0; 187], &[0; 4]),
            record(1, 0, &[0; 191], &[]),
            record(1, 8, b"x", &[]),
            record(0, 0, b"x", &[]),
            end(0, 0)[..END - 1].to_vec(),
            header(3),
            header(4),
        ] {
            assert!(started(0).accept(&body, 32, 0).is_err(), "{body:?}");
        }
        for body in [
            start(2, 1, 3, 0),
            start(0, 0, 3, 0),
            start(0, 3, 1, 0),
            start(0, 1, 3, 0)[..START - 1].to_vec(),
        ] {
            assert!(Capture::default().accept(&body, 32, 0).is_err());
        }
        assert!(
            started(0)
                .accept(&record(1, 0, &[b'x'; 190], &[]), 32, 0)
                .is_ok()
        );
    }

    #[test]
    fn severity_and_count_limits_hold() {
        let mut capture = started(0);
        assert!(capture.accept(&record(1, 0, b"x", &[]), 1, 3).is_err());
        capture.accept(&record(1, 0, b"x", &[]), 1, 2).unwrap();
        assert!(capture.accept(&record(2, 0, b"x", &[]), 1, 2).is_err());
    }

    #[test]
    fn a_window_with_kept_evidence_is_wider_than_the_count() {
        let mut capture = Capture::default();
        capture.accept(&start(0, 1, 5000, 4000), 32, 0).unwrap();
        capture.accept(&record(1, 0, b"x", &[]), 32, 0).unwrap();
        capture.accept(&record(4999, 0, b"y", &[]), 32, 0).unwrap();
        assert_eq!(capture.accept(&end(0, 2), 32, 0).unwrap()["complete"], true);
    }

    #[test]
    fn an_empty_log_completes() {
        let mut capture = Capture::default();
        capture.accept(&start(0, 1, 1, 0), 32, 0).unwrap();
        assert_eq!(capture.accept(&end(0, 0), 32, 0).unwrap()["complete"], true);
    }

    #[test]
    fn every_failure_status_and_a_lost_record_are_incomplete() {
        for (status, name, message) in [
            (0, "complete", "0 of 1"),
            (1, "changed", "changed"),
            (2, "no_buffer", "buffers"),
            (3, "not_served", "does not serve"),
            (9, "unknown", "status 9"),
        ] {
            let mut capture = started(0);
            let value = capture.accept(&end(status, 1), 32, 0).unwrap();
            assert_eq!(value["complete"], false);
            assert_eq!(value["status"], status);
            assert_eq!(value["status_name"], name);
            let error = capture.result().unwrap_err().to_string();
            assert!(error.contains(message), "{error}");
        }
    }
}
