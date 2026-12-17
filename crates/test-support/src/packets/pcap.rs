/// Base timestamp for fixtures: 2023-11-14T22:13:20Z.
pub const BASE_TS_SECS: u32 = 1_700_000_000;

/// Classic little-endian pcap file, Ethernet link type, one frame per millisecond.
pub fn write_pcap(frames: &[Vec<u8>]) -> Vec<u8> {
    let times: Vec<u32> = (0..frames.len() as u32).collect();
    write_pcap_at(frames, &times)
}

/// [`write_pcap`] with each frame at its own time: `times_ms[i]` milliseconds after
/// [`BASE_TS_SECS`] (one per frame).
pub fn write_pcap_at(frames: &[Vec<u8>], times_ms: &[u32]) -> Vec<u8> {
    assert_eq!(frames.len(), times_ms.len(), "one time per frame");
    let mut out = Vec::new();
    out.extend(0xa1b2_c3d4u32.to_le_bytes());
    out.extend(2u16.to_le_bytes());
    out.extend(4u16.to_le_bytes());
    out.extend(0i32.to_le_bytes()); // thiszone
    out.extend(0u32.to_le_bytes()); // sigfigs
    out.extend(65_535u32.to_le_bytes()); // snaplen
    out.extend(1u32.to_le_bytes()); // LINKTYPE_ETHERNET

    for (frame, ms) in frames.iter().zip(times_ms) {
        out.extend((BASE_TS_SECS + ms / 1000).to_le_bytes());
        out.extend(((ms % 1000) * 1000).to_le_bytes());
        out.extend((frame.len() as u32).to_le_bytes());
        out.extend((frame.len() as u32).to_le_bytes());
        out.extend_from_slice(frame);
    }
    out
}
