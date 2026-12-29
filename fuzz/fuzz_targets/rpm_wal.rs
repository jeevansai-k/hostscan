//! Input is a log of an SQLite database. The checksums are corrected first,
//! because random data would never get past them.

#![no_main]

use libfuzzer_sys::fuzz_target;

const PAGE: usize = 512;

fn checksum(mut sum: (u32, u32), data: &[u8]) -> (u32, u32) {
    for pair in data.chunks_exact(8) {
        let word = |at: usize| u32::from_le_bytes(pair[at..at + 4].try_into().unwrap());
        sum.0 = sum.0.wrapping_add(word(0)).wrapping_add(sum.1);
        sum.1 = sum.1.wrapping_add(word(4)).wrapping_add(sum.0);
    }
    sum
}

fn store(target: &mut [u8], sum: (u32, u32)) {
    target[..4].copy_from_slice(&sum.0.to_be_bytes());
    target[4..8].copy_from_slice(&sum.1.to_be_bytes());
}

fuzz_target!(|input: &[u8]| {
    let mut database = vec![0; 4 * PAGE];
    database[16..20].copy_from_slice(&[2, 0, 2, 2]);
    let _ = hs_inventory::apply_wal(&mut database.clone(), input);

    let mut log = input.to_vec();
    if log.len() < 32 {
        return;
    }
    log[..4].copy_from_slice(&0x377f_0682_u32.to_be_bytes());
    log[8..12].copy_from_slice(&(PAGE as u32).to_be_bytes());
    let mut sum = checksum((0, 0), &log[..24]);
    store(&mut log[24..], sum);
    let (header, frames) = log.split_at_mut(32);
    for frame in frames.chunks_exact_mut(24 + PAGE) {
        frame[8..16].copy_from_slice(&header[16..24]);
        // Small numbers, so that pages are often inside the database.
        for at in [0, 1, 4, 5] {
            frame[at] = 0;
        }
        sum = checksum(checksum(sum, &frame[..8]), &frame[24..]);
        store(&mut frame[16..], sum);
    }
    if hs_inventory::apply_wal(&mut database, &log).is_ok() {
        assert_eq!(database.len() % PAGE, 0);
    }
});
