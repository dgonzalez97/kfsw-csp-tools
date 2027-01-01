use anyhow::Result;
use csp_tools::kiss::Packet;
use pcap_file::{
    DataLink,
    pcap::{PcapHeader, PcapPacket, PcapWriter},
};
use std::{
    io::{self, Write},
    time::{SystemTime, UNIX_EPOCH},
};

struct Flushed<W>(W);

impl<W: Write> Write for Flushed<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.write_all(bytes)?;
        self.0.flush()?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub fn run(
    output: &mut dyn Write,
    mut next: impl FnMut() -> Result<Option<Packet>>,
) -> Result<u64> {
    let mut writer = PcapWriter::with_header(
        Flushed(output),
        PcapHeader {
            datalink: DataLink::USER0,
            ..Default::default()
        },
    )?;
    let mut count = 0;
    while let Some(packet) = next()? {
        writer.write_packet(&PcapPacket::new(
            SystemTime::now().duration_since(UNIX_EPOCH)?,
            packet.bytes().len() as u32,
            packet.bytes(),
        ))?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_file::pcap::PcapReader;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct State {
        bytes: Vec<u8>,
        flushed: usize,
        fail: bool,
    }
    struct Sink(Rc<RefCell<State>>);
    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let mut state = self.0.borrow_mut();
            if state.fail {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            state.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            let mut state = self.0.borrow_mut();
            state.flushed = state.bytes.len();
            Ok(())
        }
    }

    #[test]
    fn live_stream_is_flushed_and_exact() {
        let state = Rc::new(RefCell::new(State::default()));
        let packet = Packet::request(16383, 0, 63, 0, b"\xc0\xdb").unwrap();
        let mut calls = 0;
        let count = run(&mut Sink(state.clone()), || {
            let state = state.borrow();
            assert_eq!(state.flushed, state.bytes.len());
            let expected_len = if calls == 0 {
                24
            } else {
                24 + 16 + packet.bytes().len()
            };
            assert_eq!(state.bytes.len(), expected_len);
            calls += 1;
            Ok((calls == 1).then(|| packet.clone()))
        })
        .unwrap();
        assert_eq!(count, 1);
        let state = state.borrow();
        let mut reader = PcapReader::new(state.bytes.as_slice()).unwrap();
        assert_eq!(reader.header().datalink, DataLink::USER0);
        let record = reader.next_packet().unwrap().unwrap();
        assert_eq!(record.data.as_ref(), packet.bytes());
        assert_eq!(record.orig_len as usize, packet.bytes().len());
        assert!(reader.next_packet().is_none());
    }

    #[test]
    fn csp2_field_boundaries_match_kiss_parser() {
        let crc = crc::Crc::<u32>::new(&crc::CRC_32_ISCSI);
        for (shift, width) in [(46, 2), (18, 14), (32, 14), (6, 6), (12, 6), (0, 6)] {
            for bit in 0..width {
                let header = 1u64 << (shift + bit);
                let mut frame = header.to_be_bytes()[2..].to_vec();
                if header & 1 != 0 {
                    frame.extend_from_slice(&crc.checksum(&[]).to_be_bytes());
                }
                frame.extend_from_slice(&crc.checksum(&frame[6..]).to_be_bytes());
                let packet = Packet::from_kiss(&frame).unwrap();
                assert_eq!(packet.bytes()[0] >> 6, (header >> 46) as u8);
                assert_eq!(packet.source(), ((header >> 18) & 0x3fff) as u16);
                assert_eq!(packet.destination(), ((header >> 32) & 0x3fff) as u16);
                assert_eq!(packet.source_port(), ((header >> 6) & 0x3f) as u8);
                assert_eq!(packet.destination_port(), ((header >> 12) & 0x3f) as u8);
                assert_eq!(packet.flags(), (header & 0x3f) as u8);
            }
        }
    }

    #[test]
    fn disconnected_reader_stops_capture() {
        let state = Rc::new(RefCell::new(State::default()));
        let mut calls = 0;
        let result = run(&mut Sink(state.clone()), || {
            calls += 1;
            state.borrow_mut().fail = true;
            Ok(Some(Packet::request(16, 1, 40, 1, b"x")?))
        });
        assert!(result.is_err());
        assert_eq!(calls, 1);
        state.borrow_mut().fail = true;
        assert!(
            run(&mut Sink(state), || panic!(
                "must not read after header failure"
            ))
            .is_err()
        );
    }
}
