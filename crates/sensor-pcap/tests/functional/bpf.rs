//! BPF records from a handed-over descriptor (the macOS privilege split).

use std::time::{Duration, UNIX_EPOCH};

use scribe_sensor_pcap::bpf::next_record;

/// One macOS `bpf_hdr` record: header of `hdrlen` bytes, the frame, padding to 4 bytes.
fn record(secs: u32, micros: u32, frame: &[u8], hdrlen: u16) -> Vec<u8> {
    let mut r = Vec::new();
    r.extend_from_slice(&secs.to_ne_bytes());
    r.extend_from_slice(&micros.to_ne_bytes());
    r.extend_from_slice(&(frame.len() as u32).to_ne_bytes());
    r.extend_from_slice(&(frame.len() as u32).to_ne_bytes());
    r.extend_from_slice(&hdrlen.to_ne_bytes());
    r.resize(usize::from(hdrlen), 0);
    r.extend_from_slice(frame);
    while r.len() % 4 != 0 {
        r.push(0);
    }
    r
}

#[test]
fn records_follow_one_another_at_word_alignment() {
    let mut buf = record(1_700_000_000, 250_000, b"abcde", 18);
    buf.extend(record(1_700_000_001, 0, b"xyz", 20));
    let (ts, frame, advance) = next_record(&buf).unwrap();
    assert_eq!(ts, UNIX_EPOCH + Duration::from_millis(1_700_000_000_250));
    assert_eq!(frame, b"abcde");
    assert_eq!(advance, 24, "18 + 5 rounded up to 4");
    let (ts, frame, advance) = next_record(&buf[advance..]).unwrap();
    assert_eq!(ts, UNIX_EPOCH + Duration::from_secs(1_700_000_001));
    assert_eq!(frame, b"xyz");
    assert_eq!(advance, 24);
}

#[test]
fn short_or_inconsistent_records_end_the_buffer() {
    let whole = record(1, 0, b"abcdef", 18);
    assert!(next_record(&whole[..17]).is_none(), "no whole header");
    assert!(next_record(&whole[..20]).is_none(), "frame cut off");
    let mut bad = whole.clone();
    bad[16..18].copy_from_slice(&4u16.to_ne_bytes());
    assert!(
        next_record(&bad).is_none(),
        "header length under the header"
    );
    let mut huge = whole;
    huge[8..12].copy_from_slice(&u32::MAX.to_ne_bytes());
    assert!(
        next_record(&huge).is_none(),
        "capture length past the buffer"
    );
}

#[cfg(unix)]
#[test]
fn a_reader_returns_each_record_then_waits() {
    use std::io::Write;
    use std::os::fd::OwnedFd;

    use scribe_sensor_pcap::bpf::BpfReader;
    use scribe_sensor_pcap::ffi::Next;

    let (read_end, mut write_end) = std::io::pipe().unwrap();
    let fd: OwnedFd = read_end.into();
    // Non-blocking, as libpcap leaves a BPF descriptor.
    // SAFETY: setting a flag on our own descriptor.
    unsafe {
        use std::os::fd::AsRawFd;
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    let mut buf = record(10, 0, b"first", 18);
    buf.extend(record(11, 0, b"second", 18));
    write_end.write_all(&buf).unwrap();
    let mut reader = BpfReader::new(fd, 4096);
    let mut frames = Vec::new();
    loop {
        match reader.read() {
            Next::Packet { data, .. } => frames.push(data.to_vec()),
            Next::Timeout => break,
            Next::Error(e) => panic!("{e}"),
        }
    }
    assert_eq!(frames, vec![b"first".to_vec(), b"second".to_vec()]);
    assert!(
        matches!(reader.read(), Next::Timeout),
        "nothing more waiting"
    );
}

/// The pause between reads ends with the next packet, not after its whole length.
#[cfg(unix)]
#[test]
fn waiting_ends_when_a_packet_arrives() {
    use std::io::Write;
    use std::time::Instant;

    use scribe_sensor_pcap::bpf::BpfReader;

    let (read_end, mut write_end) = std::io::pipe().unwrap();
    let reader = BpfReader::new(read_end.into(), 4096);
    let start = Instant::now();
    reader.wait(Duration::from_millis(30));
    assert!(start.elapsed() >= Duration::from_millis(30), "nothing came");
    write_end.write_all(&record(10, 0, b"frame", 18)).unwrap();
    let start = Instant::now();
    reader.wait(Duration::from_secs(20));
    assert!(start.elapsed() < Duration::from_secs(10), "a packet waits");
}
