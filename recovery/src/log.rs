use crate::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

const LIMIT: u64 = 16 * 1024 * 1024;
const FRAME: usize = 256 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    version: u8,
    sequence: u64,
    previous: u32,
    payload: String,
    crc: u32,
}
fn checksum(domain: &str, n: u64, previous: u32, bytes: &[u8]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(domain.as_bytes());
    h.update(&n.to_le_bytes());
    h.update(&previous.to_le_bytes());
    h.update(bytes);
    h.finalize()
}
pub(crate) struct Log {
    file: File,
    domain: &'static str,
    sequence: u64,
    previous: u32,
}
impl Log {
    pub fn create(dir: &Path, name: &str) -> Result<()> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dir.join(name))?
            .sync_all()?;
        Ok(())
    }
    pub fn open<T: DeserializeOwned>(dir: &Path, domain: &'static str) -> Result<(Self, Vec<T>)> {
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(dir.join(domain))?;
        if file.metadata()?.len() > LIMIT {
            return Err(Error::Limit);
        }
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        let mut entries = Vec::new();
        let mut previous = 0;
        if !data.is_empty() && !data.ends_with(b"\n") {
            return Err(Error::Integrity(domain));
        }
        for line in data.split_inclusive(|b| *b == b'\n') {
            if line.len() > FRAME {
                return Err(Error::Limit);
            }
            let f: Frame = serde_json::from_slice(line).map_err(|_| Error::Integrity(domain))?;
            if f.version != 1 {
                return Err(Error::Unsupported(f.version));
            }
            let n = entries.len() as u64;
            if f.sequence != n
                || f.previous != previous
                || checksum(domain, n, previous, f.payload.as_bytes()) != f.crc
            {
                return Err(Error::Integrity(domain));
            }
            entries.push(serde_json::from_str(&f.payload)?);
            previous = f.crc;
        }
        let sequence = entries.len() as u64;
        Ok((
            Self {
                file,
                domain,
                sequence,
                previous,
            },
            entries,
        ))
    }
    pub fn append(&mut self, value: &impl Serialize) -> Result<()> {
        let payload = serde_json::to_string(value)?;
        let crc = checksum(
            self.domain,
            self.sequence,
            self.previous,
            payload.as_bytes(),
        );
        let frame = Frame {
            version: 1,
            sequence: self.sequence,
            previous: self.previous,
            payload,
            crc,
        };
        let mut bytes = serde_json::to_vec(&frame)?;
        bytes.push(b'\n');
        if bytes.len() > FRAME || self.file.metadata()?.len() + bytes.len() as u64 > LIMIT {
            return Err(Error::Limit);
        }
        let start = self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&bytes)?;
        self.file.sync_all()?;
        self.file.seek(SeekFrom::Start(start))?;
        let mut check = vec![0; bytes.len()];
        self.file.read_exact(&mut check)?;
        if bytes != check {
            return Err(Error::Integrity(self.domain));
        }
        self.sequence += 1;
        self.previous = crc;
        Ok(())
    }
}

#[cfg(test)]
impl Log {
    pub(crate) fn make_read_only(&mut self, path: &Path) {
        self.file = File::open(path).unwrap();
    }
}
