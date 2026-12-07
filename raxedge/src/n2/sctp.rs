//! Just enough SCTP (RFC 9260) to pull NGAP messages out of captured packets.
//!
//! pnet has no SCTP packet type, and only DATA chunks matter here: walk the chunks of a
//! packet (several are often bundled, e.g. SACK + DATA) and return the user data of every
//! complete DATA chunk that carries NGAP.

/// SCTP Payload Protocol Identifier of NGAP (TS 38.412).
pub const NGAP_PPID: u32 = 60;

const COMMON_HEADER_LEN: usize = 12;
const CHUNK_HEADER_LEN: usize = 4;
const DATA_HEADER_LEN: usize = 16;

const CHUNK_DATA: u8 = 0;
const FLAG_BEGINNING: u8 = 0x02;
const FLAG_ENDING: u8 = 0x01;

/// Returns the NGAP messages carried by one SCTP packet (the IP payload), in order.
///
/// Fragmented user messages (DATA chunks without both B and E set) are skipped: the messages
/// raxedge reads are far smaller than any path MTU, and SCTP implementations only fragment
/// messages that do not fit.
pub fn ngap_payloads(packet: &[u8]) -> Vec<&[u8]> {
    let mut payloads = Vec::new();
    let mut chunks = match packet.get(COMMON_HEADER_LEN..) {
        Some(chunks) => chunks,
        None => return payloads,
    };

    while chunks.len() >= CHUNK_HEADER_LEN {
        let chunk_type = chunks[0];
        let flags = chunks[1];
        let length = u16::from_be_bytes([chunks[2], chunks[3]]) as usize;
        if length < CHUNK_HEADER_LEN || length > chunks.len() {
            break; // malformed or truncated capture
        }

        let complete = flags & (FLAG_BEGINNING | FLAG_ENDING) == FLAG_BEGINNING | FLAG_ENDING;
        if chunk_type == CHUNK_DATA && complete && length >= DATA_HEADER_LEN {
            let ppid = u32::from_be_bytes([chunks[12], chunks[13], chunks[14], chunks[15]]);
            if ppid == NGAP_PPID {
                payloads.push(&chunks[DATA_HEADER_LEN..length]);
            }
        }

        // Chunks are padded to a multiple of 4 bytes; the last one may omit its padding
        let padded = length.next_multiple_of(4).min(chunks.len());
        chunks = &chunks[padded..];
    }

    payloads
}

#[cfg(test)]
mod tests {
    use super::*;

    fn data_chunk(flags: u8, ppid: u32, payload: &[u8]) -> Vec<u8> {
        let length = (DATA_HEADER_LEN + payload.len()) as u16;
        let mut chunk = vec![CHUNK_DATA, flags];
        chunk.extend(length.to_be_bytes());
        chunk.extend(1u32.to_be_bytes()); // TSN
        chunk.extend(0u16.to_be_bytes()); // stream
        chunk.extend(0u16.to_be_bytes()); // stream sequence number
        chunk.extend(ppid.to_be_bytes());
        chunk.extend(payload);
        chunk.resize(chunk.len().next_multiple_of(4), 0);
        chunk
    }

    fn sack_chunk() -> Vec<u8> {
        let mut chunk = vec![3, 0, 0, 16];
        chunk.extend([0; 12]);
        chunk
    }

    fn packet(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut packet = vec![0; COMMON_HEADER_LEN];
        for chunk in chunks {
            packet.extend(chunk);
        }
        packet
    }

    #[test]
    fn test_single_data_chunk() {
        let pkt = packet(&[data_chunk(0x03, NGAP_PPID, &[1, 2, 3, 4, 5])]);
        assert_eq!(ngap_payloads(&pkt), vec![&[1, 2, 3, 4, 5][..]]);
    }

    #[test]
    fn test_bundled_chunks() {
        let pkt = packet(&[
            sack_chunk(),
            data_chunk(0x03, NGAP_PPID, &[1, 2, 3]),
            data_chunk(0x07, NGAP_PPID, &[4, 5, 6, 7]),
        ]);
        assert_eq!(ngap_payloads(&pkt), vec![&[1, 2, 3][..], &[4, 5, 6, 7][..]]);
    }

    #[test]
    fn test_skips_fragments_and_other_protocols() {
        let pkt = packet(&[
            data_chunk(0x02, NGAP_PPID, &[1]), // first fragment
            data_chunk(0x01, NGAP_PPID, &[2]), // last fragment
            data_chunk(0x03, 46, &[3]),        // not NGAP
            data_chunk(0x03, NGAP_PPID, &[4]),
        ]);
        assert_eq!(ngap_payloads(&pkt), vec![&[4][..]]);
    }

    #[test]
    fn test_truncated_packet() {
        let mut pkt = packet(&[data_chunk(0x03, NGAP_PPID, &[1, 2, 3, 4, 5, 6, 7, 8])]);
        pkt.truncate(pkt.len() - 4);
        assert!(ngap_payloads(&pkt).is_empty());
        assert!(ngap_payloads(&[0; 4]).is_empty());
    }
}
