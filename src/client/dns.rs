//! Minimal zero-dependency RFC 1035 DNS question parser for MagicDNS interception.

const DNS_HDR_LEN: usize = 12;
const MAX_DNS_NAME_LEN: usize = 253;

/// Extracts the lowercased, trailing-dot-trimmed QNAME from a DNS wire message's first question.
/// Returns `None` if the message is malformed, truncated, or contains a compression pointer loop.
pub fn extract_dns_qname(pkt: &[u8]) -> Option<String> {
    if pkt.len() < DNS_HDR_LEN + 5 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = DNS_HDR_LEN;
    let mut jumps = 0u8;
    let mut labels = Vec::with_capacity(4);
    let mut total_len = 0usize;

    loop {
        let len_byte = *pkt.get(pos)?;
        if len_byte == 0 {
            break;
        }
        // RFC 1035 compression pointer: top two bits are 11.
        if (len_byte & 0xc0) == 0xc0 {
            let b2 = *pkt.get(pos + 1)?;
            let target = (((len_byte & 0x3f) as usize) << 8) | (b2 as usize);
            jumps = jumps.checked_add(1)?;
            if jumps > 8 || target >= pkt.len() || target == pos {
                return None;
            }
            pos = target;
            continue;
        }
        if (len_byte & 0xc0) != 0 {
            return None; // reserved label type
        }
        let label_len = len_byte as usize;
        if label_len > 63 {
            return None;
        }
        let start = pos + 1;
        let end = start.checked_add(label_len)?;
        let raw = pkt.get(start..end)?;
        if !raw.is_ascii() {
            return None;
        }
        total_len += label_len + usize::from(!labels.is_empty());
        if total_len > MAX_DNS_NAME_LEN {
            return None;
        }
        labels.push(std::str::from_utf8(raw).ok()?.to_ascii_lowercase());
        pos = end;
    }

    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_query(labels: &[&str]) -> Vec<u8> {
        let mut p = vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for l in labels {
            p.push(l.len() as u8);
            p.extend_from_slice(l.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        p
    }

    #[test]
    fn parses_valid_and_rejects_malformed_dns_queries() {
        let q = make_query(&["NAS", "tail1234", "ts", "net"]);
        assert_eq!(extract_dns_qname(&q).as_deref(), Some("nas.tail1234.ts.net"));
        assert_eq!(extract_dns_qname(&[]), None);
        assert_eq!(extract_dns_qname(&[0u8; 12]), None);

        // Compression pointer loop must return None cleanly.
        let mut loop_pkt = vec![0u8; 20];
        loop_pkt[5] = 1;
        loop_pkt[12] = 0xc0;
        loop_pkt[13] = 12;
        assert_eq!(extract_dns_qname(&loop_pkt), None);
    }
}
