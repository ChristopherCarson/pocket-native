//! Metadata for a cartridge's Download Play child, without loading its content.

use std::collections::BTreeSet;

use crate::{reader::Reader, romfs, Cia, FsError, NcchHeader, Ncsd, RomFs};

pub struct ChildMetadata<'a> {
    pub icon: &'a [u8],
    pub cia_size: u32,
}

/// Finds the child CIA's plaintext SMDH inside cartridge partition 2.
pub fn child_metadata(image: &[u8], title_id: u64) -> Result<ChildMetadata<'_>, FsError> {
    let partition = Ncsd::parse(image)?.partitions[2];
    if !partition.is_present() {
        return Err(FsError::BadCia("cartridge has no child partition"));
    }
    let start = usize::try_from(partition.offset)
        .map_err(|_| FsError::BadCia("child partition offset too large"))?;
    let size = usize::try_from(partition.size)
        .map_err(|_| FsError::BadCia("child partition size too large"))?;
    let end = start
        .checked_add(size)
        .ok_or(FsError::BadCia("child partition offset overflow"))?;
    let partition = image
        .get(start..end)
        .ok_or(FsError::BadCia("truncated child partition"))?;
    let ncch = NcchHeader::parse(partition)?;
    if !ncch.is_decrypted() {
        return Err(FsError::Encrypted(ncch.crypto_method()));
    }
    if !ncch.has_romfs() {
        return Err(FsError::BadCia("child partition has no RomFS"));
    }
    let start = usize::try_from(ncch.romfs_offset)
        .map_err(|_| FsError::BadCia("RomFS offset too large"))?;
    let size =
        usize::try_from(ncch.romfs_size).map_err(|_| FsError::BadCia("RomFS size too large"))?;
    let end = start
        .checked_add(size)
        .ok_or(FsError::BadCia("RomFS offset overflow"))?;
    let image = partition
        .get(start..end)
        .ok_or(FsError::BadCia("truncated child RomFS"))?;
    let level3 = usize::try_from(RomFs::level3_offset(image)?)
        .map_err(|_| FsError::BadRomFs("level 3 offset too large"))?;
    let header = Reader::new(image).at(level3)?;
    if header.u32(0x10)? > 2 * 1024 * 1024 || header.u32(0x20)? > 4 * 1024 * 1024 {
        return Err(FsError::BadRomFs("child metadata tables too large"));
    }
    let fs = RomFs::parse(image, 0)?;
    let wanted = format!("{title_id:016X}.cia");
    let root = fs.root()?;
    let mut directories = vec![root];
    let mut seen_dirs = BTreeSet::new();
    let mut seen_files = BTreeSet::new();
    while let Some(dir) = directories.pop() {
        let mut file = dir.first_file;
        while file != romfs::INVALID {
            if seen_files.len() >= 4096 || !seen_files.insert(file) {
                return Err(FsError::BadRomFs("cyclic or excessive child file list"));
            }
            let entry = fs.file_at(file)?;
            if entry.name.eq_ignore_ascii_case(&wanted) {
                let start = fs
                    .base
                    .checked_add(u64::from(fs.header.file_data_offset))
                    .and_then(|offset| offset.checked_add(entry.data_offset))
                    .ok_or(FsError::BadRomFs("child file offset overflow"))?;
                let end = start
                    .checked_add(entry.data_size)
                    .ok_or(FsError::BadRomFs("child file size overflow"))?;
                let start = usize::try_from(start)
                    .map_err(|_| FsError::BadRomFs("child file offset too large"))?;
                let end = usize::try_from(end)
                    .map_err(|_| FsError::BadRomFs("child file end too large"))?;
                let cia = image
                    .get(start..end)
                    .ok_or(FsError::BadRomFs("truncated child CIA"))?;
                let cia_size = u32::try_from(entry.data_size)
                    .map_err(|_| FsError::BadCia("child CIA exceeds 4 GiB"))?;
                return Ok(ChildMetadata {
                    icon: Cia::icon_metadata(cia, title_id)?,
                    cia_size,
                });
            }
            file = entry.next_sibling;
        }
        let mut child = dir.first_child;
        while child != romfs::INVALID {
            if seen_dirs.len() >= 4096 || !seen_dirs.insert(child) {
                return Err(FsError::BadRomFs(
                    "cyclic or excessive child directory list",
                ));
            }
            let entry = fs.dir_at(child)?;
            child = entry.next_sibling;
            directories.push(entry);
        }
    }
    Err(FsError::PathNotFound(wanted))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::romfs_build::{self, BuildFile};

    const TITLE: u64 = 0x0004_0001_0003_0800;

    fn cia(title_id: u64) -> Vec<u8> {
        let tmd_start = 0x2040;
        let tmd_size = 0x194;
        let content_start = 0x2200;
        let meta_start = content_start + 0x40;
        let mut cia = vec![0; meta_start + 0x400 + 0x36C0];
        cia[..4].copy_from_slice(&0x2020u32.to_le_bytes());
        cia[0x10..0x14].copy_from_slice(&(tmd_size as u32).to_le_bytes());
        cia[0x14..0x18].copy_from_slice(&0x3AC0u32.to_le_bytes());
        cia[0x18..0x20].copy_from_slice(&0x40u64.to_le_bytes());
        cia[tmd_start..tmd_start + 4].copy_from_slice(&0x10004u32.to_be_bytes());
        cia[tmd_start + 0x140 + 0x4C..tmd_start + 0x140 + 0x54]
            .copy_from_slice(&title_id.to_be_bytes());
        // Content is deliberately not a decrypted NCCH.
        cia[content_start..content_start + 4].copy_from_slice(b"test");
        cia[meta_start + 0x400..meta_start + 0x404].copy_from_slice(b"SMDH");
        cia[meta_start + 0x408] = 0x5A;
        cia
    }

    fn cartridge_at(path: String, child: Vec<u8>) -> Vec<u8> {
        let level3 = romfs_build::build(&[BuildFile { path, data: child }]);
        let romfs_size = (0x60 + level3.len()).next_multiple_of(0x200);
        let partition_size = 0x200 + romfs_size;
        let mut image = vec![0; 0x200 + partition_size];
        image[0x100..0x104].copy_from_slice(b"NCSD");
        image[0x130..0x134].copy_from_slice(&1u32.to_le_bytes());
        image[0x134..0x138].copy_from_slice(&((partition_size / 0x200) as u32).to_le_bytes());
        let p = &mut image[0x200..];
        p[0x100..0x104].copy_from_slice(b"NCCH");
        p[0x104..0x108].copy_from_slice(&((partition_size / 0x200) as u32).to_le_bytes());
        p[0x18F] = 4;
        p[0x1B0..0x1B4].copy_from_slice(&1u32.to_le_bytes());
        p[0x1B4..0x1B8].copy_from_slice(&((romfs_size / 0x200) as u32).to_le_bytes());
        let ivfc = &mut p[0x200..];
        ivfc[..4].copy_from_slice(b"IVFC");
        ivfc[4..8].copy_from_slice(&0x10000u32.to_le_bytes());
        ivfc[0x4C..0x50].copy_from_slice(&4u32.to_le_bytes());
        ivfc[0x60..0x60 + level3.len()].copy_from_slice(&level3);
        image
    }

    fn cartridge(child: Vec<u8>) -> Vec<u8> {
        cartridge_at(format!("{TITLE:016X}.cia"), child)
    }

    #[test]
    fn reads_child_metadata_without_decrypting_content() {
        let image = cartridge(cia(TITLE));
        let icon = child_metadata(&image, TITLE).unwrap().icon;
        assert_eq!(icon.len(), 0x36C0);
        assert_eq!(&icon[..4], b"SMDH");
        assert_eq!(icon[8], 0x5A);
        assert!(matches!(
            child_metadata(&image, TITLE + 1),
            Err(FsError::PathNotFound(_))
        ));
        assert!(matches!(
            child_metadata(&cartridge(cia(TITLE + 1)), TITLE),
            Err(FsError::BadCia(_))
        ));
        assert!(child_metadata(&image[..image.len() - 1], TITLE).is_err());
    }

    #[test]
    fn finds_child_in_named_directories_and_rejects_bad_metadata() {
        let image = cartridge_at(format!("child/{TITLE:016X}.cia"), cia(TITLE));
        assert!(child_metadata(&image, TITLE).is_ok());

        let mut bad = cia(TITLE);
        bad[0x18..0x20].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(child_metadata(&cartridge(bad), TITLE).is_err());

        let mut bad = cia(TITLE);
        bad[0x14..0x18].copy_from_slice(&0x400u32.to_le_bytes());
        assert!(child_metadata(&cartridge(bad), TITLE).is_err());
    }

    #[test]
    fn rejects_cyclic_romfs_metadata() {
        let mut image = cartridge(cia(TITLE));
        let level3 = 0x200 + 0x200 + 0x60;
        let dir_meta_offset =
            u32::from_le_bytes(image[level3 + 0xC..level3 + 0x10].try_into().unwrap()) as usize;
        let dir_meta = level3 + dir_meta_offset;
        let child = u32::from_le_bytes(image[dir_meta + 8..dir_meta + 12].try_into().unwrap());
        let sibling = dir_meta + child as usize + 4;
        image[sibling..sibling + 4].copy_from_slice(&child.to_le_bytes());
        assert!(matches!(
            child_metadata(&image, TITLE),
            Err(FsError::BadRomFs(_))
        ));
    }
}
