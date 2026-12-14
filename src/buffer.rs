use crate::Result;

pub(crate) const BUF_SIZE: usize = 4096;
const MAX_COMPRESSION_TARGETS: usize = 64;
const MAX_NAME_OCTETS: usize = 255;
const _: () = assert!(
    BUF_SIZE <= 0x3FFF,
    "compression pointers carry a 14-bit offset"
);

pub struct BytePacketBuffer {
    pub buf: [u8; BUF_SIZE],
    pub pos: usize,
    overflow: bool,
    canonical: bool,
    compression_targets: [u16; MAX_COMPRESSION_TARGETS],
    compression_target_count: usize,
}

impl Default for BytePacketBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl BytePacketBuffer {
    pub fn new() -> BytePacketBuffer {
        BytePacketBuffer {
            buf: [0; BUF_SIZE],
            pos: 0,
            overflow: false,
            canonical: false,
            compression_targets: [0; MAX_COMPRESSION_TARGETS],
            compression_target_count: 0,
        }
    }

    /// RFC 4034 §6.2 canonical form: names are written uncompressed and lowercased.
    pub fn canonical() -> Self {
        Self {
            canonical: true,
            ..Self::new()
        }
    }

    pub fn from_bytes(data: &[u8]) -> Self {
        let mut buf = Self::new();
        let len = data.len().min(BUF_SIZE);
        buf.buf[..len].copy_from_slice(&data[..len]);
        buf
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn filled(&self) -> &[u8] {
        &self.buf[..self.pos]
    }

    /// True iff a `write*` errored because the buffer was full (#142).
    pub fn overflowed(&self) -> bool {
        self.overflow
    }

    pub fn step(&mut self, steps: usize) -> Result<()> {
        self.pos += steps;
        Ok(())
    }

    pub fn seek(&mut self, pos: usize) -> Result<()> {
        self.pos = pos;
        Ok(())
    }

    pub fn read(&mut self) -> Result<u8> {
        if self.pos >= BUF_SIZE {
            return Err("End of buffer".into());
        }
        let res = self.buf[self.pos];
        self.pos += 1;
        Ok(res)
    }

    pub fn get(&self, pos: usize) -> Result<u8> {
        if pos >= BUF_SIZE {
            return Err("End of buffer".into());
        }
        Ok(self.buf[pos])
    }

    pub fn get_range(&self, start: usize, len: usize) -> Result<&[u8]> {
        let end = start.checked_add(len).ok_or("End of buffer")?;
        if end > BUF_SIZE {
            return Err("End of buffer".into());
        }
        Ok(&self.buf[start..end])
    }

    pub fn read_to(&mut self, end: usize) -> Result<Vec<u8>> {
        let len = end
            .checked_sub(self.pos)
            .ok_or("RDLENGTH too short for the fixed fields")?;
        let bytes = self.get_range(self.pos, len)?.to_vec();
        self.pos = end;
        Ok(bytes)
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        let res = ((self.read()? as u16) << 8) | (self.read()? as u16);
        Ok(res)
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        let res = ((self.read()? as u32) << 24)
            | ((self.read()? as u32) << 16)
            | ((self.read()? as u32) << 8)
            | (self.read()? as u32);
        Ok(res)
    }

    /// Read a qname, handling label compression (pointer jumps).
    /// Converts wire format like [3]www[6]google[3]com[0] into "www.google.com".
    /// A name with no labels reads as ".". Callers match on that, not on "".
    ///
    /// Label bytes are escaped per RFC 1035 §5.1:
    /// - literal `.` within a label → `\.`
    /// - literal `\` → `\\`
    /// - bytes outside `0x21..=0x7E` (excluding `.` and `\`) → `\DDD` (3-digit decimal)
    pub fn read_qname(&mut self, outstr: &mut String) -> Result<()> {
        let mut pos = self.pos();
        let mut jumped = false;
        let max_jumps = 5;
        let mut jumps_performed = 0;
        let mut octets = 1;
        let mut delim = "";

        loop {
            if jumps_performed > max_jumps {
                return Err(format!("Limit of {} jumps exceeded", max_jumps).into());
            }

            let len = self.get(pos)?;

            if (len & 0xC0) == 0xC0 {
                if !jumped {
                    self.seek(pos + 2)?;
                }

                let b2 = self.get(pos + 1)? as u16;
                let offset = (((len as u16) ^ 0xC0) << 8) | b2;
                pos = offset as usize;

                jumped = true;
                jumps_performed += 1;
                continue;
            } else if (len & 0xC0) != 0 {
                // RFC 1035 §4.1.4: 01/10 are reserved. Refuse rather than
                // consume up to 191 bytes of garbage (e.g. a pointer landing
                // mid-label, as observed against Tailscale MagicDNS, #142).
                return Err(format!("Reserved label length bits: 0x{:02x}", len).into());
            } else {
                pos += 1;

                if len == 0 {
                    break;
                }

                octets += 1 + len as usize;
                if octets > MAX_NAME_OCTETS {
                    return Err(format!("Name longer than {MAX_NAME_OCTETS} octets").into());
                }

                outstr.push_str(delim);

                let str_buffer = self.get_range(pos, len as usize)?;
                for &b in str_buffer {
                    let c = b.to_ascii_lowercase();
                    match c {
                        b'.' => outstr.push_str("\\."),
                        b'\\' => outstr.push_str("\\\\"),
                        0x21..=0x7E => outstr.push(c as char),
                        _ => {
                            outstr.push('\\');
                            outstr.push((b'0' + c / 100) as char);
                            outstr.push((b'0' + (c / 10) % 10) as char);
                            outstr.push((b'0' + c % 10) as char);
                        }
                    }
                }

                delim = ".";
                pos += len as usize;
            }
        }

        if !jumped {
            self.seek(pos)?;
        }
        if outstr.is_empty() {
            outstr.push('.');
        }

        Ok(())
    }

    pub fn write(&mut self, val: u8) -> Result<()> {
        if self.pos >= BUF_SIZE {
            self.overflow = true;
            return Err("End of buffer".into());
        }
        self.buf[self.pos] = val;
        self.pos += 1;
        Ok(())
    }

    pub fn write_u8(&mut self, val: u8) -> Result<()> {
        self.write(val)
    }

    pub fn write_u16(&mut self, val: u16) -> Result<()> {
        self.write_bytes(&val.to_be_bytes())
    }

    pub fn write_u32(&mut self, val: u32) -> Result<()> {
        self.write_bytes(&val.to_be_bytes())
    }

    /// Write a qname in wire format, parsing RFC 1035 §5.1 text escapes.
    /// See `read_qname` for the escape grammar.
    pub fn write_qname(&mut self, qname: &str) -> Result<()> {
        if qname.is_empty() || qname == "." {
            self.write_u8(0)?;
            return Ok(());
        }

        let start = self.pos;
        let bytes = qname.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            let len_pos = self.pos;
            self.write_u8(0)?; // placeholder length byte, backpatched below
            let body_start = self.pos;

            while i < bytes.len() && bytes[i] != b'.' {
                let b = bytes[i];
                if b == b'\\' {
                    i += 1;
                    let c1 = *bytes.get(i).ok_or("trailing backslash in qname")?;
                    if c1.is_ascii_digit() {
                        let c2 = *bytes
                            .get(i + 1)
                            .ok_or("invalid \\DDD escape: expected 3 digits")?;
                        let c3 = *bytes
                            .get(i + 2)
                            .ok_or("invalid \\DDD escape: expected 3 digits")?;
                        if !c2.is_ascii_digit() || !c3.is_ascii_digit() {
                            return Err("invalid \\DDD escape: expected 3 digits".into());
                        }
                        let val =
                            (c1 - b'0') as u16 * 100 + (c2 - b'0') as u16 * 10 + (c3 - b'0') as u16;
                        if val > 255 {
                            return Err(format!("\\DDD escape out of range: {}", val).into());
                        }
                        self.write_u8(val as u8)?;
                        i += 3;
                    } else {
                        // \. \\ and any other \X → literal next byte
                        self.write_u8(c1)?;
                        i += 1;
                    }
                } else {
                    self.write_u8(b)?;
                    i += 1;
                }

                if self.pos - body_start > 0x3f {
                    return Err("Single label exceeds 63 characters of length".into());
                }
            }

            let label_len = self.pos - body_start;
            if label_len == 0 && i < bytes.len() {
                // Empty label from leading/consecutive dots — roll back the placeholder.
                self.pos = len_pos;
            } else {
                self.set(len_pos, label_len as u8)?;
            }

            if i < bytes.len() && bytes[i] == b'.' {
                i += 1;
            }
        }

        self.write_u8(0)?;
        if self.canonical {
            // After escape resolution, so \065 lowercases too. Length bytes are below 0x40.
            self.buf[start..self.pos].make_ascii_lowercase();
        }
        Ok(())
    }

    /// `write_qname` plus RFC 1035 §4.1.4 compression: a name a previous
    /// `write_qname_compressed` wrote in full becomes a pointer.
    pub fn write_qname_compressed(&mut self, qname: &str) -> Result<()> {
        let start = self.pos;
        self.write_qname(qname)?;
        if self.canonical || self.buf[start] == 0 {
            return Ok(());
        }
        let len = self.pos - start;
        let earlier = self.compression_targets[..self.compression_target_count]
            .iter()
            .map(|&t| usize::from(t))
            .find(|&t| self.buf[t..t + len] == self.buf[start..self.pos]);
        if let Some(target) = earlier {
            self.pos = start;
            return self.write_u16(0xC000 | target as u16);
        }
        if self.compression_target_count < MAX_COMPRESSION_TARGETS {
            self.compression_targets[self.compression_target_count] = start as u16;
            self.compression_target_count += 1;
        }
        Ok(())
    }

    #[inline]
    pub fn write_bytes(&mut self, data: &[u8]) -> Result<()> {
        let end = self.pos + data.len();
        if end > BUF_SIZE {
            self.overflow = true;
            return Err("End of buffer".into());
        }
        self.buf[self.pos..end].copy_from_slice(data);
        self.pos = end;
        Ok(())
    }

    pub fn set(&mut self, pos: usize, val: u8) -> Result<()> {
        if pos >= BUF_SIZE {
            return Err("End of buffer".into());
        }
        self.buf[pos] = val;
        Ok(())
    }

    pub fn set_u16(&mut self, pos: usize, val: u16) -> Result<()> {
        let field = self.buf.get_mut(pos..pos + 2).ok_or("End of buffer")?;
        field.copy_from_slice(&val.to_be_bytes());
        Ok(())
    }
}

/// A typed name as `read_qname` returns it off the wire, so it matches parsed
/// names byte for byte. Fails where `write_qname` would.
pub fn canonical_name(name: &str) -> Result<String> {
    let mut buf = BytePacketBuffer::new();
    buf.write_qname(name)?;
    buf.seek(0)?;
    let mut out = String::new();
    buf.read_qname(&mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(wire: &[u8]) -> String {
        let mut buf = BytePacketBuffer::from_bytes(wire);
        let mut out = String::new();
        buf.read_qname(&mut out).unwrap();
        out
    }

    fn write_then_read(text: &str) -> String {
        let mut buf = BytePacketBuffer::new();
        buf.write_qname(text).unwrap();
        let wire_end = buf.pos();
        buf.seek(0).unwrap();
        let mut out = String::new();
        buf.read_qname(&mut out).unwrap();
        assert_eq!(
            buf.pos(),
            wire_end,
            "reader should consume exactly what writer wrote"
        );
        out
    }

    #[test]
    fn read_plain_domain() {
        // [3]www[6]google[3]com[0]
        let wire = b"\x03www\x06google\x03com\x00";
        assert_eq!(roundtrip(wire), "www.google.com");
    }

    #[test]
    fn read_label_with_literal_dot_is_escaped() {
        // fanf2's example: [8]exa.mple[3]com[0] — two labels, first contains 0x2E
        let wire = b"\x08exa.mple\x03com\x00";
        assert_eq!(roundtrip(wire), "exa\\.mple.com");
    }

    #[test]
    fn read_label_with_backslash_is_escaped() {
        // [4]a\bc[3]com[0]
        let wire = b"\x04a\\bc\x03com\x00";
        assert_eq!(roundtrip(wire), "a\\\\bc.com");
    }

    #[test]
    fn read_label_with_nonprintable_byte_uses_decimal_escape() {
        // [4]\x00foo[3]com[0] — null byte at label start
        let wire = b"\x04\x00foo\x03com\x00";
        assert_eq!(roundtrip(wire), "\\000foo.com");
    }

    #[test]
    fn read_label_with_space_uses_decimal_escape() {
        // Space (0x20) is outside 0x21..=0x7E, so it must be decimal-escaped.
        let wire = b"\x05a b c\x00";
        assert_eq!(roundtrip(wire), "a\\032b\\032c");
    }

    fn labels(lens: &[usize]) -> Vec<u8> {
        lens.iter()
            .flat_map(|&len| std::iter::once(len as u8).chain(std::iter::repeat_n(b'a', len)))
            .collect()
    }

    #[test]
    fn read_qname_caps_names_at_255_octets() {
        for (lens, octets, ok) in [
            ([63, 63, 63, 61], 255, true),
            ([63, 63, 63, 62], 256, false),
        ] {
            let wire = [labels(&lens), vec![0]].concat();
            assert_eq!(wire.len(), octets);
            let read = BytePacketBuffer::from_bytes(&wire).read_qname(&mut String::new());
            assert_eq!(read.is_ok(), ok, "{octets} octets");
        }
    }

    #[test]
    fn read_qname_counts_octets_across_pointers() {
        let target = [labels(&[63, 63]), vec![0]].concat();
        let wire = [target.clone(), labels(&[63, 63]), vec![0xC0, 0]].concat();
        let mut buf = BytePacketBuffer::from_bytes(&wire);
        buf.seek(target.len()).unwrap();
        assert!(buf.read_qname(&mut String::new()).is_err());
    }

    #[test]
    fn write_plain_domain() {
        let mut buf = BytePacketBuffer::new();
        buf.write_qname("www.google.com").unwrap();
        assert_eq!(&buf.buf[..buf.pos], b"\x03www\x06google\x03com\x00");
    }

    #[test]
    fn write_escaped_dot_does_not_split_label() {
        let mut buf = BytePacketBuffer::new();
        buf.write_qname("exa\\.mple.com").unwrap();
        assert_eq!(&buf.buf[..buf.pos], b"\x08exa.mple\x03com\x00");
    }

    #[test]
    fn write_escaped_backslash() {
        let mut buf = BytePacketBuffer::new();
        buf.write_qname("a\\\\bc.com").unwrap();
        assert_eq!(&buf.buf[..buf.pos], b"\x04a\\bc\x03com\x00");
    }

    #[test]
    fn write_decimal_escape_yields_raw_byte() {
        let mut buf = BytePacketBuffer::new();
        buf.write_qname("\\000foo.com").unwrap();
        assert_eq!(&buf.buf[..buf.pos], b"\x04\x00foo\x03com\x00");
    }

    #[test]
    fn write_skips_empty_labels() {
        // Leading dot — first (empty) label is rolled back.
        let mut buf = BytePacketBuffer::new();
        buf.write_qname(".foo.com").unwrap();
        assert_eq!(&buf.buf[..buf.pos], b"\x03foo\x03com\x00");

        // Consecutive dots — middle empty label is rolled back.
        let mut buf = BytePacketBuffer::new();
        buf.write_qname("foo..com").unwrap();
        assert_eq!(&buf.buf[..buf.pos], b"\x03foo\x03com\x00");
    }

    #[test]
    fn write_rejects_out_of_range_decimal_escape() {
        let mut buf = BytePacketBuffer::new();
        assert!(buf.write_qname("\\999foo.com").is_err());
    }

    #[test]
    fn write_rejects_trailing_backslash() {
        let mut buf = BytePacketBuffer::new();
        assert!(buf.write_qname("foo\\").is_err());
    }

    #[test]
    fn write_rejects_short_decimal_escape() {
        let mut buf = BytePacketBuffer::new();
        assert!(buf.write_qname("\\1").is_err());
    }

    #[test]
    fn write_rejects_label_over_63_bytes() {
        // 64 bytes exceeds the wire-format label cap.
        let mut buf = BytePacketBuffer::new();
        assert!(buf.write_qname(&"a".repeat(64)).is_err());

        // 63 bytes is the maximum permitted label length.
        let mut buf = BytePacketBuffer::new();
        assert!(buf.write_qname(&"a".repeat(63)).is_ok());
    }

    #[test]
    fn roundtrip_preserves_dot_in_label() {
        assert_eq!(write_then_read("exa\\.mple.com"), "exa\\.mple.com");
    }

    #[test]
    fn roundtrip_preserves_backslash_in_label() {
        assert_eq!(write_then_read("a\\\\b.com"), "a\\\\b.com");
    }

    #[test]
    fn roundtrip_preserves_nonprintable_byte() {
        assert_eq!(write_then_read("\\000foo.com"), "\\000foo.com");
    }

    #[test]
    fn root_name_empty_and_dot_both_produce_single_zero() {
        let mut a = BytePacketBuffer::new();
        a.write_qname("").unwrap();
        let mut b = BytePacketBuffer::new();
        b.write_qname(".").unwrap();
        assert_eq!(&a.buf[..a.pos], b"\x00");
        assert_eq!(&b.buf[..b.pos], b"\x00");
    }

    #[test]
    fn compressed_write_points_repeated_names_back() {
        let mut buf = BytePacketBuffer::new();
        for name in ["www.example.com", "www.example.com", "mail.example.com"] {
            buf.write_qname_compressed(name).unwrap();
        }
        assert_eq!(
            &buf.filled()[17..],
            b"\xc0\x00\x04mail\x07example\x03com\x00"
        );
    }

    #[test]
    fn canonical_write_spells_out_repeated_names_in_lowercase() {
        let mut buf = BytePacketBuffer::canonical();
        for name in ["Mail.Example", "mail.example"] {
            buf.write_qname_compressed(name).unwrap();
        }
        assert_eq!(buf.filled(), b"\x04mail\x07example\x00".repeat(2));
    }

    #[test]
    fn read_qname_rejects_reserved_label_high_bits() {
        // RFC 1035 §4.1.4: 01/10 are reserved (only 00 = label, 11 = pointer).
        let mut wire = vec![0x80];
        wire.extend(std::iter::repeat_n(b'a', 128));
        wire.push(0);
        let mut buf = BytePacketBuffer::from_bytes(&wire);
        assert!(buf.read_qname(&mut String::new()).is_err());
    }

    #[test]
    fn read_qname_rejects_pointer_landing_mid_label() {
        // [3]foo[0]<c0 02> — pointer jumps to offset 2 ('o' = 0x6f), whose
        // reserved bits trip the guard. Observed against Tailscale MagicDNS (#142).
        let mut buf = BytePacketBuffer::from_bytes(b"\x03foo\x00\xc0\x02");
        buf.seek(5).unwrap();
        assert!(buf.read_qname(&mut String::new()).is_err());
    }

    #[test]
    fn get_range_length_overflow_errors_not_panics() {
        // A length near usize::MAX must not overflow the bounds check into a
        // false pass (then a reversed-slice panic). Guards the rdlength-underflow
        // class at the buffer layer.
        let buf = BytePacketBuffer::from_bytes(b"abcd");
        assert!(buf.get_range(2, usize::MAX).is_err());
        assert!(buf.get_range(usize::MAX, 8).is_err());
    }
}
