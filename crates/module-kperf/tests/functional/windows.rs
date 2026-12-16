//! Windows: the arithmetic on `GetSystemTimes`, the raw `\Memory` counters and the raw
//! `\PhysicalDisk(*)` arrays (the calls themselves run on Windows only).

use scribe_module_kperf::windows::{cpu_from, disks_from, memory_from, Raw};
use scribe_module_kperf::CpuTimes;

#[test]
fn kernel_time_includes_idle() {
    assert_eq!(
        cpu_from(6_000, 8_000, 2_000),
        CpuTimes {
            busy: 4_000,
            total: 10_000
        }
    );
}

#[test]
fn page_reads_are_the_major_faults() {
    let m = memory_from(
        Some(50_000),
        Some(800),
        Some(2_400),
        Some(300),
        Some(4 << 30),
    );
    assert_eq!(m.minor_faults, Some(49_200));
    assert_eq!(m.major_faults, Some(800));
    assert_eq!((m.swap_in, m.swap_out), (Some(2_400), Some(300)));
    assert_eq!(m.available, Some(4 << 30));
    assert_eq!(m.pressure, None);
    assert_eq!(
        memory_from(None, Some(1), None, None, None).minor_faults,
        None
    );
}

#[test]
fn disks_come_from_the_instances_without_total() {
    let raw = |values: &[(&str, i64, i64)]| -> Raw {
        values
            .iter()
            .map(|(n, a, b)| ((*n).to_owned(), *a, *b))
            .collect()
    };
    let counters = [
        raw(&[("0 C:", 1_000, 0), ("1 D:", 10, 0), ("_Total", 1_010, 0)]),
        raw(&[("0 C:", 500, 0), ("1 D:", 0, 0), ("_Total", 500, 0)]),
        raw(&[("0 C:", 4_096_000, 0), ("1 D:", 40_960, 0)]),
        raw(&[("0 C:", 2_048_000, 0), ("1 D:", 0, 0)]),
        // Average timer: total time in ticks of 10 MHz, transfers.
        raw(&[("0 C:", 30_000_000, 1_500)]),
    ];
    let disks = disks_from(&counters, Some(10_000_000));
    assert_eq!(disks.len(), 2, "{disks:?}");
    let c = &disks[0];
    assert_eq!(c.name, "0 C:");
    assert_eq!((c.reads, c.writes), (1_000, 500));
    assert_eq!((c.read_bytes, c.write_bytes), (4_096_000, 2_048_000));
    assert_eq!(c.io_time_us, Some(3_000_000), "3 s in all");
    assert_eq!(disks[1].io_time_us, None, "no time for D:");
    assert!(disks_from(&counters, None)[0].io_time_us.is_none());
    let missing = [
        counters[0].clone(),
        Raw::new(),
        counters[2].clone(),
        counters[3].clone(),
        counters[4].clone(),
    ];
    assert!(
        disks_from(&missing, None).is_empty(),
        "writes unknown: no disk"
    );
}
