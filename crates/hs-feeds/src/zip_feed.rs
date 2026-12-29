//! Feeds in the OSV format: one zip file for each distribution.

use std::fs::File;
use std::io::{self, Read, Seek};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use hs_vulndb::FeedFile;
use zip::ZipArchive;

use crate::mirror::Mirror;
use crate::{Feed, FeedError, MAX_TOTAL_SIZE, Sink, Source, parse_osv, threads};

/// The largest record in the feed of Ubuntu has 6 MB. Several are in memory at
/// once, so this also limits how much a hostile feed can use.
const MAX_FILE_SIZE: u64 = 64 << 20;
/// Beyond this share of the feed, fetching everything is as fast.
const FULL_DOWNLOAD_PERCENT: u64 = 60;

trait ReadSeek: Read + Seek + Send {}
impl<T: Read + Seek + Send> ReadSeek for T {}

enum Location {
    Local(PathBuf),
    Remote(String, Mirror),
}

impl Location {
    fn archive(&self) -> Result<ZipArchive<Box<dyn ReadSeek + '_>>, FeedError> {
        let reader: Box<dyn ReadSeek + '_> = match self {
            Self::Local(path) => Box::new(io::BufReader::new(File::open(path)?)),
            Self::Remote(_, mirror) => Box::new(io::BufReader::new(mirror.reader())),
        };
        Ok(ZipArchive::new(reader)?)
    }
}

impl From<zip::result::ZipError> for FeedError {
    fn from(error: zip::result::ZipError) -> Self {
        Self::Invalid(error.to_string())
    }
}

/// A zip file with one record in each file.
pub(crate) struct ZipFeed {
    location: Location,
    files: Vec<FeedFile>,
    /// For each file, its position in the archive, and where its compressed
    /// data is, including the header.
    places: Vec<(usize, Range<u64>)>,
}

impl ZipFeed {
    pub(crate) fn from_file(path: &Path) -> Result<Self, FeedError> {
        Self::new(Location::Local(path.to_owned()))
    }

    pub(crate) fn online(
        feed: Feed,
        dir: &Path,
        progress: &(dyn Fn(&str) + Sync),
    ) -> Result<Self, FeedError> {
        let name = feed.name().replace(' ', "%20");
        let url = format!("https://osv-vulnerabilities.storage.googleapis.com/{name}/all.zip");
        let mirror = Mirror::open(&url, dir)?;
        mirror.fetch_directory(progress)?;
        Self::new(Location::Remote(url, mirror))
    }

    /// Lists the files.
    fn new(location: Location) -> Result<Self, FeedError> {
        let archive = location.archive()?;
        let directory = archive.central_directory_start();
        let (mut files, mut places) = (Vec::new(), Vec::new());
        let (mut starts, mut total) = (Vec::new(), 0_u64);
        for index in 0..archive.len() {
            // Unlike `by_index`, this uses the directory only. Reading anything
            // else here would download the whole feed.
            let file = archive.by_index_data(index)?;
            let name = file.name()?.into_owned();
            starts.push(file.header_start());
            if !name.ends_with(".json") {
                continue;
            }
            total = total.saturating_add(file.size());
            if file.size() > MAX_FILE_SIZE || total > MAX_TOTAL_SIZE {
                return Err(FeedError::Invalid(format!(
                    "{name} makes the feed too large"
                )));
            }
            places.push((index, file.header_start()..directory));
            files.push(FeedFile {
                name,
                crc32: file.crc32(),
                size: file.size(),
            });
        }
        // A file ends where the next one starts.
        starts.sort_unstable();
        for (_, span) in &mut places {
            let next = starts.partition_point(|start| *start <= span.start);
            span.end = starts.get(next).copied().unwrap_or(directory);
        }
        drop(archive);
        Ok(Self {
            location,
            files,
            places,
        })
    }
}

impl Source for ZipFeed {
    fn url(&self) -> String {
        match &self.location {
            Location::Local(path) => path.display().to_string(),
            Location::Remote(url, _) => url.clone(),
        }
    }

    fn files(&self) -> &[FeedFile] {
        &self.files
    }

    fn prepare(
        &self,
        changed: &[usize],
        progress: &(dyn Fn(&str) + Sync),
    ) -> Result<(), FeedError> {
        let Location::Remote(_, mirror) = &self.location else {
            return Ok(());
        };
        let spans = || {
            changed
                .iter()
                .filter_map(|i| self.places.get(*i))
                .map(|(_, s)| s.clone())
        };
        let needed: u64 = spans().map(|span| span.end - span.start).sum();
        if needed * 100 > mirror.size() * FULL_DOWNLOAD_PERCENT {
            mirror.fetch(std::iter::once(0..mirror.size()), progress)
        } else {
            mirror.fetch(spans(), progress)
        }
    }

    fn read(&self, changed: &[usize], sink: &Sink) -> Result<(), FeedError> {
        let next = AtomicUsize::new(0);
        let work = || -> Result<(), FeedError> {
            let mut archive = self.location.archive()?;
            while let Some(index) = changed.get(next.fetch_add(1, Ordering::Relaxed)) {
                let Some((file, (position, _))) =
                    self.files.get(*index).zip(self.places.get(*index))
                else {
                    continue;
                };
                let mut content = Vec::new();
                // Reading to the end also verifies the checksum.
                archive
                    .by_index(*position)?
                    .take(MAX_FILE_SIZE)
                    .read_to_end(&mut content)?;
                if !sink.add(&file.name, parse_osv(&content)) {
                    break;
                }
            }
            Ok(())
        };
        thread::scope(|scope| {
            let workers: Vec<_> = (0..threads()).map(|_| scope.spawn(work)).collect();
            workers.into_iter().try_for_each(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|_| Err(FeedError::Invalid("a parser failed".into())))
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use tempfile::NamedTempFile;
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use super::*;

    #[test]
    fn listing_needs_only_the_directory() {
        let mut zip = ZipWriter::new(io::Cursor::new(Vec::new()));
        for name in ["a.json", "other.txt", "b.json"] {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(name.repeat(50).as_bytes()).unwrap();
        }
        let mut bytes = zip.finish().unwrap().into_inner();
        let archive = ZipArchive::new(io::Cursor::new(bytes.clone())).unwrap();
        let directory = archive.central_directory_start();
        // Everything that would have to be downloaded is unusable.
        bytes[..usize::try_from(directory).unwrap()].fill(0);
        let mut file = NamedTempFile::new().unwrap();
        file.write_all(&bytes).unwrap();

        let feed = ZipFeed::from_file(file.path()).unwrap();
        let names: Vec<_> = feed.files().iter().map(|file| file.name.as_str()).collect();
        assert_eq!(names, ["a.json", "b.json"]);
        assert_eq!(feed.files()[0].size, 300);
        let [(_, first), (_, second)] = &feed.places[..] else {
            panic!("two files")
        };
        assert_eq!(first.start, 0);
        // The first span ends before the text file, the last at the directory.
        assert!(first.end < second.start);
        assert_eq!(second.end, directory);
    }
}
