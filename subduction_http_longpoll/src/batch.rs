//! Optional framing for HTTP uploads and poll responses. The bytes inside each
//! frame are opaque to the transport, just like a single-message response.

use alloc::vec::Vec;

pub(crate) const MEDIA_TYPE: &str = "application/vnd.subduction.batch.v1";
const MAX_FRAMES: usize = 64;
pub(crate) const MAX_BYTES: usize = 1024 * 1024;

pub(crate) fn is_batch(content_type: &str) -> bool {
    let media = content_type
        .split_once(';')
        .map_or(content_type, |(media, _)| media);
    media.trim().eq_ignore_ascii_case(MEDIA_TYPE)
}

/// Ask for another frame only if its prefix fits. The caller keeps the
/// first frame that does not fit for the next body.
pub(crate) fn encode(
    first: Vec<u8>,
    mut next: impl FnMut(usize) -> Option<Vec<u8>>,
) -> (&'static str, Vec<u8>) {
    const SINGLE: &str = "application/octet-stream";
    let Some(second) = (MAX_BYTES - 8).checked_sub(first.len()).and_then(&mut next) else {
        return (SINGLE, first);
    };
    let mut body = Vec::with_capacity(first.len() + second.len() + 8);
    let mut append = |frame: Vec<u8>| {
        #[allow(clippy::expect_used)]
        let len = u32::try_from(frame.len()).expect("frame bounded by 1 MiB batch limit");
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(&frame);
        (MAX_BYTES - 4).checked_sub(body.len())
    };
    append(first);
    let mut remaining = append(second);
    for _ in 2..MAX_FRAMES {
        let Some(frame) = remaining.and_then(&mut next) else {
            break;
        };
        remaining = append(frame);
    }
    (MEDIA_TYPE, body)
}

/// Validate the entire body before delivering any frames. A length prefix
/// never determines an allocation.
pub(crate) fn decode(mut body: &[u8]) -> Option<Vec<&[u8]>> {
    if body.len() > MAX_BYTES {
        return None;
    }
    let mut frames = Vec::new();
    while !body.is_empty() {
        if frames.len() == MAX_FRAMES {
            return None;
        }
        let (prefix, rest) = body.split_first_chunk::<4>()?;
        let (frame, rest) = rest.split_at_checked(u32::from_be_bytes(*prefix) as usize)?;
        frames.push(frame);
        body = rest;
    }
    (!frames.is_empty()).then_some(frames)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_type_allows_parameters_but_requires_the_exact_version() {
        assert!(is_batch(
            "Application/Vnd.Subduction.Batch.V1; charset=binary"
        ));
        assert!(!is_batch("application/vnd.subduction.batch.v10"));
        assert!(!is_batch("application/octet-stream"));
    }

    #[test]
    fn malformed_batches_are_rejected() {
        assert!(decode(&[]).is_none());
        assert!(decode(&[0, 0, 0, 1, 42, 0]).is_none());
        assert!(decode(&[0xff; 4]).is_none());
        assert!(decode(&[0; (MAX_FRAMES + 1) * 4]).is_none());
    }
}
