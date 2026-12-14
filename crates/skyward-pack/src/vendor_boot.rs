//! Vendor boot images with header version 4, where the recovery ramdisk is
//! one fragment of the vendor ramdisk rather than a partition of its own:
//! the fragment the table names `recovery` as type 2. The platform fragment
//! (type 1), any other fragment the OEM added, the DTB, the bootconfig and
//! their places in the image are kept as they are; only that fragment and
//! the sizes that depend on it change.

use anyhow::{ensure, Context, Result};

const HEADER_SIZE: usize = 2128;
const ENTRY_SIZE: usize = 108;
const RECOVERY_TYPE: usize = 2;

pub struct VendorBoot {
    header: Vec<u8>,
    ramdisk: Vec<u8>,
    dtb: Vec<u8>,
    table: Vec<u8>,
    bootconfig: Vec<u8>,
    page: usize,
    entry_size: usize,
    entries: Vec<Entry>,
}

struct Entry {
    index: usize,
    offset: usize,
    size: usize,
    kind: usize,
    name: String,
}

fn u32le(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

fn put_u32le(bytes: &mut [u8], at: usize, value: usize) -> Result<()> {
    bytes[at..at + 4].copy_from_slice(&u32::try_from(value).context("section too large for the header")?.to_le_bytes());
    Ok(())
}

fn align(value: usize, page: usize) -> usize {
    value.div_ceil(page) * page
}

fn slice(bytes: &[u8], at: usize, len: usize, what: &str) -> Result<Vec<u8>> {
    bytes.get(at..at + len).map(<[u8]>::to_vec).with_context(|| format!("{what} runs past the end of the image"))
}

impl VendorBoot {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() >= HEADER_SIZE && &bytes[..8] == b"VNDRBOOT", "not a vendor boot image");
        let version = u32le(bytes, 8);
        let page = u32le(bytes, 12);
        ensure!(version == 4 && page == 4096, "vendor boot header version {version} with {page}-byte pages; only version 4 with 4096-byte pages is supported");
        let ramdisk_size = u32le(bytes, 24);
        let header_size = u32le(bytes, 2096);
        let dtb_size = u32le(bytes, 2100);
        let table_size = u32le(bytes, 2112);
        let count = u32le(bytes, 2116);
        let entry_size = u32le(bytes, 2120);
        let bootconfig_size = u32le(bytes, 2124);
        ensure!(header_size >= HEADER_SIZE, "a {header_size}-byte header is shorter than the fields read here");
        ensure!(entry_size >= ENTRY_SIZE, "a {entry_size}-byte fragment table entry is shorter than one read here");
        ensure!(table_size == count * entry_size, "the fragment table is {table_size} bytes, not {count} entries of {entry_size} bytes");

        let ramdisk_start = align(header_size, page);
        let dtb_start = align(ramdisk_start + ramdisk_size, page);
        let table_start = align(dtb_start + dtb_size, page);
        let bootconfig_start = align(table_start + table_size, page);
        let header = slice(bytes, 0, header_size, "header")?;
        let ramdisk = slice(bytes, ramdisk_start, ramdisk_size, "vendor ramdisk")?;
        let dtb = slice(bytes, dtb_start, dtb_size, "dtb")?;
        let table = slice(bytes, table_start, table_size, "fragment table")?;
        let bootconfig = slice(bytes, bootconfig_start, bootconfig_size, "bootconfig")?;

        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            let e = &table[index * entry_size..(index + 1) * entry_size];
            let size = u32le(e, 0);
            let offset = u32le(e, 4);
            let kind = u32le(e, 8);
            let raw_name = &e[12..44];
            let name = raw_name.split(|b| *b == 0).next().unwrap_or_default();
            let name = String::from_utf8_lossy(name).into_owned();
            ensure!(offset + size <= ramdisk_size, "fragment {name:?} runs past the vendor ramdisk");
            entries.push(Entry { index, offset, size, kind, name });
        }
        ensure!(entries.iter().filter(|e| e.kind == RECOVERY_TYPE).count() == 1, "expected exactly one recovery fragment (type 2)");

        Ok(VendorBoot { header, ramdisk, dtb, table, bootconfig, page, entry_size, entries })
    }

    /// The recovery fragment, as it is stored (compressed).
    pub fn recovery_fragment(&self) -> Result<&[u8]> {
        let e = self.entries.iter().find(|e| e.kind == RECOVERY_TYPE).context("no recovery fragment")?;
        self.ramdisk.get(e.offset..e.offset + e.size).context("recovery fragment outside the vendor ramdisk")
    }

    /// Put `payload` in the place of the recovery fragment, moving the
    /// fragments after it and rewriting their places in the table.
    pub fn replace_recovery(&mut self, payload: &[u8]) -> Result<()> {
        let old = std::mem::take(&mut self.ramdisk);
        let mut ramdisk = Vec::with_capacity(old.len() + payload.len());
        for entry in self.entries.iter_mut() {
            let (index, offset, size, kind) = (entry.index, entry.offset, entry.size, entry.kind);
            ensure!(offset + size <= old.len(), "fragment {} runs past the vendor ramdisk", entry.name);
            let at = ramdisk.len();
            if kind == RECOVERY_TYPE {
                ramdisk.extend_from_slice(payload);
            } else {
                ramdisk.extend_from_slice(&old[offset..offset + size]);
            }
            let len = ramdisk.len() - at;
            let slot = index * self.entry_size;
            put_u32le(&mut self.table, slot, len)?;
            put_u32le(&mut self.table, slot + 4, at)?;
            entry.offset = at;
            entry.size = len;
        }
        put_u32le(&mut self.header, 24, ramdisk.len())?;
        self.ramdisk = ramdisk;
        Ok(())
    }

    /// The image up to the end of its bootconfig, padded the way the stock
    /// image is; the vbmeta image and footer come after it.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(self.header.len() + self.ramdisk.len() + self.dtb.len() + self.table.len() + self.bootconfig.len() + 4 * self.page);
        out.extend_from_slice(&self.header);
        out.resize(align(out.len(), self.page), 0);
        for part in [&self.ramdisk, &self.dtb, &self.table, &self.bootconfig] {
            out.extend_from_slice(part);
            out.resize(align(out.len(), self.page), 0);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(ramdisk: &[u8], table: &[u8], count: usize) -> Vec<u8> {
        let mut out = vec![0u8; 4096];
        out[..8].copy_from_slice(b"VNDRBOOT");
        put_u32le(&mut out, 8, 4).unwrap();
        put_u32le(&mut out, 12, 4096).unwrap();
        put_u32le(&mut out, 24, ramdisk.len()).unwrap();
        put_u32le(&mut out, 2096, HEADER_SIZE).unwrap();
        put_u32le(&mut out, 2100, 8).unwrap();
        put_u32le(&mut out, 2104, 0).unwrap();
        put_u32le(&mut out, 2112, table.len()).unwrap();
        put_u32le(&mut out, 2116, count).unwrap();
        put_u32le(&mut out, 2120, ENTRY_SIZE).unwrap();
        put_u32le(&mut out, 2124, 0).unwrap();
        out.resize(4096, 0);
        out.extend_from_slice(ramdisk);
        out.resize(align(out.len(), 4096), 0);
        out.extend_from_slice(&[0u8; 8]);
        out.resize(align(out.len(), 4096), 0);
        out.extend_from_slice(table);
        out.resize(align(out.len(), 4096), 0);
        out
    }

    fn entry(size: usize, offset: usize, kind: u32, name: &str) -> Vec<u8> {
        let mut e = vec![0u8; ENTRY_SIZE];
        put_u32le(&mut e, 0, size).unwrap();
        put_u32le(&mut e, 4, offset).unwrap();
        put_u32le(&mut e, 8, kind as usize).unwrap();
        e[12..12 + name.len()].copy_from_slice(name.as_bytes());
        e
    }

    #[test]
    fn replacing_the_recovery_fragment_moves_the_others_and_keeps_them() {
        let mut table = entry(4, 0, 1, "");
        table.extend(entry(4, 4, RECOVERY_TYPE as u32, "recovery"));
        table.extend(entry(4, 8, 0, "16K"));
        let bytes = image(b"aaaaBBBBcccc", &table, 3);
        let mut vb = VendorBoot::parse(&bytes).unwrap();
        vb.replace_recovery(b"ZZZZZZ").unwrap();
        assert_eq!(vb.recovery_fragment().unwrap(), b"ZZZZZZ");
        let out = vb.to_bytes().unwrap();
        let back = VendorBoot::parse(&out).unwrap();
        assert_eq!(back.recovery_fragment().unwrap(), b"ZZZZZZ");
        // the platform fragment and the OEM's own fragment are still there, in order
        assert_eq!(&back.ramdisk[..4], b"aaaa");
        assert_eq!(&back.ramdisk[10..14], b"cccc");
    }

    #[test]
    fn an_image_without_a_recovery_fragment_is_refused() {
        let table = entry(4, 0, 1, "");
        let bytes = image(b"aaaa", &table, 1);
        assert!(VendorBoot::parse(&bytes).is_err());
    }
}
