//! Minimal pure-Rust ZIP archive writer using flate2 Deflate + crc32fast.
//! Used to build valid OOXML (.docx / .xlsx) archives without extra dependencies.

use std::io::Write;

use crc32fast::Hasher;
use flate2::write::DeflateEncoder;
use flate2::Compression;

struct ZipEntryRecord {
    name: Vec<u8>,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    local_header_offset: u32,
}

#[derive(Default)]
pub struct ZipArchiveBuilder {
    buffer: Vec<u8>,
    entries: Vec<ZipEntryRecord>,
}

impl ZipArchiveBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_file(&mut self, name: &str, data: &[u8]) -> std::io::Result<()> {
        let name_bytes = name.as_bytes().to_vec();
        let mut hasher = Hasher::new();
        hasher.update(data);
        let crc32 = hasher.finalize();

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        let compressed = encoder.finish()?;

        let local_header_offset = u32::try_from(self.buffer.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "zip archive > 4 GiB")
        })?;
        let compressed_size = u32::try_from(compressed.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "zip entry > 4 GiB")
        })?;
        let uncompressed_size = u32::try_from(data.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "zip entry > 4 GiB")
        })?;
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "zip entry name too long")
        })?;

        // Local file header (30 bytes + name)
        self.buffer
            .extend_from_slice(&0x0403_4b50_u32.to_le_bytes());
        self.buffer.extend_from_slice(&20_u16.to_le_bytes()); // version needed: 2.0
        self.buffer.extend_from_slice(&0x0800_u16.to_le_bytes()); // UTF-8 filename flag
        self.buffer.extend_from_slice(&8_u16.to_le_bytes()); // compression: Deflate (8)
        self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // mod time
        self.buffer.extend_from_slice(&0x5421_u16.to_le_bytes()); // mod date
        self.buffer.extend_from_slice(&crc32.to_le_bytes());
        self.buffer
            .extend_from_slice(&compressed_size.to_le_bytes());
        self.buffer
            .extend_from_slice(&uncompressed_size.to_le_bytes());
        self.buffer.extend_from_slice(&name_len.to_le_bytes());
        self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // extra len
        self.buffer.extend_from_slice(&name_bytes);
        self.buffer.extend_from_slice(&compressed);

        self.entries.push(ZipEntryRecord {
            name: name_bytes,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset,
        });
        Ok(())
    }

    pub fn finish(mut self) -> std::io::Result<Vec<u8>> {
        let central_dir_offset = u32::try_from(self.buffer.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "zip archive > 4 GiB")
        })?;

        for entry in &self.entries {
            let name_len = u16::try_from(entry.name.len()).map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "zip entry name too long")
            })?;
            // Central directory file header (46 bytes + name)
            self.buffer
                .extend_from_slice(&0x0201_4b50_u32.to_le_bytes());
            self.buffer.extend_from_slice(&20_u16.to_le_bytes()); // version made by
            self.buffer.extend_from_slice(&20_u16.to_le_bytes()); // version needed
            self.buffer.extend_from_slice(&0x0800_u16.to_le_bytes()); // UTF-8 flag
            self.buffer.extend_from_slice(&8_u16.to_le_bytes()); // deflate
            self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // mod time
            self.buffer.extend_from_slice(&0x5421_u16.to_le_bytes()); // mod date
            self.buffer.extend_from_slice(&entry.crc32.to_le_bytes());
            self.buffer
                .extend_from_slice(&entry.compressed_size.to_le_bytes());
            self.buffer
                .extend_from_slice(&entry.uncompressed_size.to_le_bytes());
            self.buffer.extend_from_slice(&name_len.to_le_bytes());
            self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // extra len
            self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // comment len
            self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // disk number
            self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // internal attrs
            self.buffer.extend_from_slice(&0_u32.to_le_bytes()); // external attrs
            self.buffer
                .extend_from_slice(&entry.local_header_offset.to_le_bytes());
            self.buffer.extend_from_slice(&entry.name);
        }

        let central_dir_size = u32::try_from(self.buffer.len())
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::InvalidInput, "zip archive > 4 GiB")
            })?
            .saturating_sub(central_dir_offset);
        let entry_count = u16::try_from(self.entries.len()).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "too many zip entries")
        })?;

        // End of central directory record (22 bytes)
        self.buffer
            .extend_from_slice(&0x0605_4b50_u32.to_le_bytes());
        self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // disk number
        self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // central dir start disk
        self.buffer.extend_from_slice(&entry_count.to_le_bytes());
        self.buffer.extend_from_slice(&entry_count.to_le_bytes());
        self.buffer
            .extend_from_slice(&central_dir_size.to_le_bytes());
        self.buffer
            .extend_from_slice(&central_dir_offset.to_le_bytes());
        self.buffer.extend_from_slice(&0_u16.to_le_bytes()); // comment len

        Ok(self.buffer)
    }
}
