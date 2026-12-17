//! The page lists (manifest format 2, `manifest::PAGES_PATH`): the SHA-256
//! of every 4 KiB page of every file the manifest lists, so that a page
//! read from the boot volume can be checked on its own, at every read
//! (ROADMAP MEM step 2; ARCHITECTURE "The boot volume"). The file is read
//! whole once; each file's list in it is checked against the SHA-256 its
//! manifest entry carries, which the signature covers.

use super::manifest::{Entry, Manifest, PAGE, page_list_len};
use super::sha256;

/// What `check` found wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PagesError {
    /// A version 1 manifest: it has no page lists.
    NoPageLists,
    /// The file is not as long as the lists the manifest describes.
    Length { expected: u64, found: u64 },
}

/// Checks the page-list file `bytes` against the manifest `m`: its
/// length, then each file's list against its entry, calling `bad` with
/// each entry whose list is not the manifest's and where it starts.
/// Returns how many lists match (all of them: the file can be used).
pub fn check<'a>(
    m: &Manifest<'a>,
    bytes: &[u8],
    mut bad: impl FnMut(&Entry<'a>, u64),
) -> Result<usize, PagesError> {
    let lists = m.page_lists().ok_or(PagesError::NoPageLists)?;
    let expected: u64 = m.entries().map(|e| page_list_len(e.size)).sum();
    if bytes.len() as u64 != expected {
        return Err(PagesError::Length { expected, found: bytes.len() as u64 });
    }
    let mut good = 0;
    for (e, at) in lists {
        let list = &bytes[at as usize..(at + page_list_len(e.size)) as usize];
        if Some(sha256::digest(list)) == e.pages_sha256 {
            good += 1;
        } else {
            bad(&e, at);
        }
    }
    Ok(good)
}

/// Whether `data` is page `n` of the file whose list starts at `at` in
/// the checked page-list file `bytes`: its hash is the list's (`data` is
/// the page's bytes, shorter for a file's last page).
pub fn page_matches(bytes: &[u8], at: u64, n: u64, data: &[u8]) -> bool {
    let i = (at + n * 32) as usize;
    data.len() as u64 <= PAGE
        && bytes.get(i..i + 32).is_some_and(|want| sha256::digest(data) == *want)
}

#[cfg(test)]
mod tests {
    use super::super::manifest::{Header, encode, encoded_len, key_id, verify};
    use super::*;
    use ed25519_compact::{KeyPair, Seed};
    use std::vec::Vec;

    fn list(data: &[u8]) -> Vec<u8> {
        data.chunks(PAGE as usize).flat_map(sha256::digest).collect()
    }

    /// A manifest of `files` and their page-list file.
    fn release(files: &[(&'static str, &[u8])]) -> (Vec<u8>, Vec<u8>, KeyPair) {
        let pair = KeyPair::from_seed(Seed::new([3; 32]));
        let lists: Vec<Vec<u8>> = files.iter().map(|(_, d)| list(d)).collect();
        let entries: Vec<Entry> = files
            .iter()
            .zip(&lists)
            .map(|((path, d), l)| Entry {
                path,
                size: d.len() as u64,
                sha256: sha256::digest(d),
                pages_sha256: Some(sha256::digest(l)),
            })
            .collect();
        let header = Header { release: 1, floor: 1, key_id: key_id(&pair.pk) };
        let mut m = std::vec![0u8; encoded_len(&entries)];
        encode(&mut m, &header, &entries, |b| *pair.sk.sign(b, None)).unwrap();
        (m, lists.concat(), pair)
    }

    #[test]
    fn every_page_is_checked_against_its_list() {
        let big: Vec<u8> = (0..10_000u32).map(|i| (i ^ (i >> 8)) as u8).collect();
        let (m, pages, pair) = release(&[("/a", b"small"), ("/b", &big), ("/c", b"")]);
        let m = verify(&m, &pair.pk).unwrap();
        assert_eq!(check(&m, &pages, |e, _| panic!("{} refused", e.path)), Ok(3));
        let (_, b_at) = m.page_lists().unwrap().nth(1).unwrap();
        assert_eq!(b_at, 32);
        for (n, page) in big.chunks(PAGE as usize).enumerate() {
            assert!(page_matches(&pages, b_at, n as u64, page), "page {n}");
        }
        // A changed byte, the wrong page, a page too long: refused.
        let mut changed = big[4096..8192].to_vec();
        changed[7] ^= 1;
        assert!(!page_matches(&pages, b_at, 1, &changed));
        assert!(!page_matches(&pages, b_at, 0, &big[4096..8192]));
        assert!(!page_matches(&pages, b_at, 0, &big[..4097]));
        // Past the lists: no page there.
        assert!(!page_matches(&pages, b_at, 3, &big[..10]));
        assert!(page_matches(&pages, 0, 0, b"small"));
    }

    #[test]
    fn a_changed_list_or_length_is_refused() {
        let big: Vec<u8> = (0..10_000u32).map(|i| (i * 3) as u8).collect();
        let (m, pages, pair) = release(&[("/a", b"small"), ("/b", &big)]);
        let m = verify(&m, &pair.pk).unwrap();
        let mut bad = pages.clone();
        bad[40] ^= 1; // in /b's list
        let mut refused = Vec::new();
        assert_eq!(check(&m, &bad, |e, at| refused.push((e.path, at))), Ok(1));
        assert_eq!(refused, [("/b", 32)]);
        assert_eq!(
            check(&m, &pages[..pages.len() - 1], |_, _| {}),
            Err(PagesError::Length { expected: 128, found: 127 })
        );
    }
}
