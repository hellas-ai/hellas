//! Authenticate a chunk-aligned window of a Xet file with the two Merkle
//! subtrees around it, as returned by the CAS file-chunk-hashes endpoint.
use super::*;
use hellas_xet::Chunk;
use serde::Deserialize;
use std::ops::Range;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Proof {
    file_size: u64,
    windows: [Window; 1],
    hash_ranges: [Option<Gap>; 2],
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Window {
    dirty_byte_range: [u64; 2],
}
#[derive(Deserialize)]
struct Gap {
    nodes: Vec<Node>,
    levels: Vec<[usize; 2]>,
}
#[derive(Deserialize)]
struct Node {
    #[serde(deserialize_with = "hub_hash")]
    hash: XetHash,
    size: u64,
}

fn invalid() -> FetchError {
    FetchError::Malformed("invalid Xet range proof".into())
}

/// Nodes are serialized from left to right: the prefixes ascend the levels,
/// then the suffixes descend. The gap must cover exactly `length` bytes.
fn append_gap(gap: Option<Gap>, length: u64, out: &mut Vec<(u8, Chunk)>) -> Result<()> {
    let Some(gap) = gap else {
        return if length == 0 { Ok(()) } else { Err(invalid()) };
    };
    if gap.levels.len() > 64
        || gap
            .nodes
            .iter()
            .try_fold(0u64, |sum, node| sum.checked_add(node.size))
            != Some(length)
    {
        return Err(invalid());
    }
    let mut nodes = gap.nodes.into_iter();
    let levels = gap.levels.iter().enumerate();
    for (level, count) in levels
        .clone()
        .map(|(i, p)| (i, p[0]))
        .chain(levels.rev().map(|(i, p)| (i, p[1])))
    {
        if count > nodes.len() {
            return Err(invalid());
        }
        out.extend(
            nodes
                .by_ref()
                .take(count)
                .map(|n| (level as u8, Chunk::new(n.hash, n.size))),
        );
    }
    if nodes.len() != 0 {
        return Err(invalid());
    }
    Ok(())
}

impl HfCas {
    /// Reconstruct the chunk-aligned window covering `range` and check it
    /// against the file ID. Returns the window's offset and bytes.
    pub(crate) fn read_window(
        &self,
        object: hellas_rpc::ContentRef,
        range: &Range<u64>,
        pool: &crate::content::Reservations,
    ) -> Result<(u64, bytes::Bytes)> {
        let _metadata = pool
            .reserve(TOKEN_BODY_LIMIT + 2 * RECONSTRUCTION_BODY_LIMIT)
            .map_err(|_| FetchError::Capacity)?;
        let token = self.token()?;
        let url = format!("{}/v2/file-chunk-hashes/{}", token.cas_url, object.id());
        let body = get(
            &url,
            Some(&token.access_token),
            Some(("X-Range-Dirty", range)),
            RECONSTRUCTION_BODY_LIMIT,
        )?;
        let proof: Proof = serde_json::from_slice(&body).map_err(|_| invalid())?;
        let [start, end] = proof.windows[0].dirty_byte_range;
        if proof.file_size != object.bytes()
            || end > proof.file_size
            || start > range.start
            || end < range.end
        {
            return Err(invalid());
        }
        // The proof chooses the window, so it is charged before it is fetched.
        let window = pool
            .reserve(end - start)
            .map_err(|_| FetchError::Capacity)?;
        let plan = self.reconstruction(&token, object.id().digest(), Some(&(start..end)))?;
        let mut bytes = Vec::new();
        self.write_plan(&plan, end - start, &mut bytes, pool)?;
        let [before, after] = proof.hash_ranges;
        let mut nodes = Vec::new();
        append_gap(before, start, &mut nodes)?;
        nodes.extend(hellas_xet::chunk(&bytes).into_iter().map(|c| (0, c)));
        append_gap(after, proof.file_size - end, &mut nodes)?;
        if hellas_xet::file_hash_from_proof(nodes) != Some(object.id().digest()) {
            return Err(invalid());
        }
        Ok((start, crate::content::charged(bytes.into(), window)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::content::testing::{framed, hub};
    use serde_json::json;

    /// Header reads fetch and reuse one proved window; a modified payload is refused.
    #[test]
    fn a_header_read_fetches_only_its_proved_window() {
        let data = vec![0; 4 * hellas_xet::MAX_CHUNK_SIZE];
        let object = hellas_rpc::ContentRef::for_bytes(&data);
        let chunks = hellas_xet::chunk(&data);
        let window = chunks[0].data_len as usize;
        let sha = "a".repeat(40);
        for corrupt in [false, true] {
            let (url, server) = hub(|base| {
                let nodes: Vec<_> = chunks[1..]
                    .iter()
                    .map(|c| json!({"hash":c.hash.to_string(),"size":c.data_len}))
                    .collect();
                let proof = json!({"fileSize":data.len(),"windows":[{"dirtyByteRange":[0,window]}],"hashRanges":[null,{"nodes":nodes,"levels":[[nodes.len(),0]]}]});
                let mut frame = framed(&data[..window]);
                frame[8] ^= u8::from(corrupt);
                let plan = json!({"terms":[{"hash":XetHash::ZERO.to_string(),"unpacked_length":window,"range":{"start":0,"end":1}}],"xorbs":{XetHash::ZERO.to_string():[{"url":format!("{base}/payload"),"ranges":[{"chunks":{"start":0,"end":1},"bytes":{"start":0,"end":frame.len()-1}}]}]}});
                vec![
                    (
                        format!("/api/models/org/repo/xet-read-token/{sha}"),
                        200,
                        json!({"accessToken":"t","casUrl":base})
                            .to_string()
                            .into_bytes(),
                    ),
                    (
                        format!("/v2/file-chunk-hashes/{}", object.id()),
                        200,
                        proof.to_string().into_bytes(),
                    ),
                    (
                        format!("/v2/reconstructions/{}", object.id()),
                        200,
                        plan.to_string().into_bytes(),
                    ),
                    // The only payload is the first chunk's frame.
                    ("/payload".into(), 206, frame),
                ]
            });
            let cas = HfCas::new(format!("hf://org/repo@{sha}").parse().unwrap()).with_hub(url);
            let file = RepoFile {
                path: "weights.gguf".into(),
                size: object.bytes(),
                xet_hash: Some(object.id().to_string()),
                lfs: None,
            };
            let file = PinnedFile::from_entry(&cas, &file).unwrap();
            let pool = crate::content::Reservations::ram(64 << 20);
            let first = file.read_range(0..8, &pool);
            server.join().unwrap();
            if corrupt {
                assert!(first.is_err());
            } else {
                assert_eq!(first.unwrap().as_ref(), &data[..8]);
                // The hub has stopped serving; this read reuses the window.
                assert_eq!(
                    file.read_range(8..256, &pool).unwrap().as_ref(),
                    &data[8..256]
                );
            }
        }
    }
}
