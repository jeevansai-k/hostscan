//! SQLite keeps recent changes in a write-ahead log next to the database. This
//! copies them into the database image, following the
//! [file format](https://www.sqlite.org/fileformat2.html#walformat).

const LOG_HEADER: usize = 32;
const FRAME_HEADER: usize = 24;

/// Applies all complete transactions in `log` to `database`, and marks the
/// image as not needing a log.
///
/// # Errors
///
/// Returns a description if the log does not fit the database.
pub fn apply(database: &mut Vec<u8>, log: &[u8]) -> Result<(), &'static str> {
    if let Some(header) = log.get(..LOG_HEADER) {
        copy_frames(database, log, header)?;
    }
    // 1 means that there is no log, 2 that there is one. An image in memory
    // cannot have one.
    if let Some(versions) = database.get_mut(18..20)
        && versions == [2, 2]
    {
        versions.fill(1);
    }
    Ok(())
}

fn word(bytes: &[u8], at: usize) -> u32 {
    let word = bytes
        .get(at..at + 4)
        .and_then(|b| <[u8; 4]>::try_from(b).ok());
    u32::from_be_bytes(word.unwrap_or_default())
}

fn copy_frames(database: &mut Vec<u8>, log: &[u8], header: &[u8]) -> Result<(), &'static str> {
    let big_endian = match word(header, 0) {
        0x377f_0682 => false,
        0x377f_0683 => true,
        _ => return Err("the write-ahead log is damaged"),
    };
    let page_size = usize::try_from(word(header, 8)).unwrap_or(0);
    let stored = database
        .get(16..18)
        .and_then(|b| <[u8; 2]>::try_from(b).ok())
        .map_or(0, |b| usize::from(u16::from_be_bytes(b)));
    // 65536 does not fit into the field and is written as 1.
    let database_page_size = if stored == 1 { 65_536 } else { stored };
    // A difference is a known attack on SQLite itself (RUSTSEC-2026-0459).
    if !page_size.is_power_of_two() || page_size != database_page_size {
        return Err("the write-ahead log belongs to another database");
    }
    let mut sum = checksum((0, 0), header.get(..24).unwrap_or_default(), big_endian);
    if sum != (word(header, 24), word(header, 28)) {
        // The log was being created. It holds nothing yet.
        return Ok(());
    }

    // Changes count only once their transaction is complete.
    let mut pending: Vec<(usize, &[u8])> = Vec::new();
    let frames = log
        .get(LOG_HEADER..)
        .unwrap_or_default()
        .chunks_exact(FRAME_HEADER + page_size);
    for frame in frames {
        let (head, page) = frame.split_at(FRAME_HEADER);
        // Old frames stay in the file after it is reused.
        if head.get(8..16) != header.get(16..24) {
            break;
        }
        sum = checksum(sum, head.get(..8).unwrap_or_default(), big_endian);
        sum = checksum(sum, page, big_endian);
        if sum != (word(head, 16), word(head, 20)) {
            break;
        }
        let number = usize::try_from(word(head, 0)).unwrap_or(0);
        pending.push((
            number
                .checked_sub(1)
                .ok_or("the write-ahead log is damaged")?,
            page,
        ));
        let pages_after_commit = usize::try_from(word(head, 4)).unwrap_or(0);
        if pages_after_commit > 0 {
            let size = pages_after_commit.checked_mul(page_size);
            let limit = database.len() + log.len();
            let size = size
                .filter(|size| *size <= limit)
                .ok_or("the write-ahead log is damaged")?;
            database.resize(size, 0);
            for (index, page) in pending.drain(..) {
                // Pages beyond the end were removed again by the transaction.
                if let Some(target) = database.get_mut(index * page_size..(index + 1) * page_size) {
                    target.copy_from_slice(page);
                }
            }
        }
    }
    Ok(())
}

fn checksum(start: (u32, u32), data: &[u8], big_endian: bool) -> (u32, u32) {
    let number = |b: [u8; 4]| {
        if big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    data.as_chunks::<8>().0.iter().fold(start, |(a, b), chunk| {
        let [x0, x1, x2, x3, y0, y1, y2, y3] = *chunk;
        let a = a.wrapping_add(number([x0, x1, x2, x3])).wrapping_add(b);
        let b = b.wrapping_add(number([y0, y1, y2, y3])).wrapping_add(a);
        (a, b)
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rusqlite::Connection;

    use super::*;

    fn count(image: &[u8]) -> i64 {
        let mut db = Connection::open_in_memory().unwrap();
        db.deserialize_read_exact("main", image, image.len(), true)
            .unwrap();
        db.query_row("SELECT count(*) FROM t", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn applies_what_sqlite_wrote() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let db = Connection::open(&path).unwrap();
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; CREATE TABLE t (x); INSERT INTO t VALUES (1);").unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        for _ in 0..50 {
            db.execute("INSERT INTO t VALUES (randomblob(3000))", [])
                .unwrap();
        }
        let read = |name: &str| fs::read(dir.path().join(name)).unwrap();
        let (database, log) = (read("db"), read("db-wal"));
        assert!(log.len() > 150_000);

        let with = |log: &[u8]| {
            let mut image = database.clone();
            apply(&mut image, log).map(|()| count(&image))
        };
        assert_eq!(with(b"").unwrap(), 1);
        assert_eq!(with(&log).unwrap(), 51);
        // A change that was cut off does not count, but earlier ones do.
        assert_eq!(with(&log[..log.len() - 1]).unwrap(), 50);
        let mut damaged = log.clone();
        let middle = damaged.len() / 2;
        damaged[middle] ^= 1;
        assert!((2..50).contains(&with(&damaged).unwrap()));

        let mut other_page_size = log.clone();
        other_page_size[10] ^= 0x30;
        assert!(with(&other_page_size).is_err());
        assert!(with(&[7; 100]).is_err());
    }
}
