///|
/// Standard Internet checksum (16-bit one's complement sum). OSPF callers use
/// packet_checksum, which excludes both Checksum and the 64-bit Authentication
/// field as required by RFC 2328 A.3.1 and D.4/D.5.
pub fn internet_checksum(data : Bytes) -> Int32 {
  let mut sum = 0
  let mut index = 0
  while index + 1 < data.length() {
    sum = sum + (data.at(index).to_int() << 8) + data.at(index + 1).to_int()
    // Fold on every word so the public helper also accepts buffers over 64 KiB.
    sum = (sum & 0xffff) + (sum >> 16)
    index = index + 2
  }
  if index < data.length() {
    sum = sum + (data.at(index).to_int() << 8)
  }
  while sum >> 16 != 0 {
    sum = (sum & 0xFFFF) + (sum >> 16)
  }
  sum.lnot() & 0xFFFF
}

///|
/// Fletcher checksum over ISO 8473 Annex B, as required for LSAs by RFC 2328
/// 12.1.7. The input is the checksummed byte range (the caller excludes the LS
/// age field), with the 2-byte checksum field already zeroed.
///
/// The result is the 16-bit value to store: high byte first. A stored value of
/// zero is defined by 12.1.7 to be a checksum failure.
pub fn fletcher_checksum(data : Bytes) -> Int32 {
  let mut c0 = 0
  let mut c1 = 0
  for index in 0..<data.length() {
    c0 = (c0 + data.at(index).to_int()) % 255
    c1 = (c1 + c0) % 255
  }
  let len = data.length()
  let mut x = ((len - 15) % 255 * c0 - c1) % 255
  if x <= 0 {
    x = x + 255
  }
  let mut y = 510 - c0 - x
  if y > 255 {
    y = y - 255
  }
  (x << 8) | y
}

///|
/// A.3.1: the checksum covers the whole OSPF packet except the Checksum field
/// itself (bytes 12-13) and the 64-bit Authentication field (bytes 16-23). The
/// AuType field (bytes 14-15) is part of the checksummed data.
fn ospf_checksum(ospf_bytes : Bytes) -> Int32 {
  if ospf_bytes.length() < 24 {
    return 0
  }
  let input : Array[Byte] = []
  for index in 0..<12 {
    input.push(ospf_bytes.at(index))
  }
  for index in 14..<16 {
    input.push(ospf_bytes.at(index))
  }
  for index in 24..<ospf_bytes.length() {
    input.push(ospf_bytes.at(index))
  }
  internet_checksum(Bytes::from_array(input))
}

///|
/// Verifies an OSPF packet header checksum, excluding Authentication per A.3.1.
pub fn verify_packet_checksum(ospf_bytes : Bytes) -> Bool {
  if ospf_bytes.length() < 24 {
    return false
  }
  let stored = (ospf_bytes.at(12).to_int() << 8) | ospf_bytes.at(13).to_int()
  ospf_checksum(ospf_bytes) == stored
}

///|
/// Computes the OSPF packet checksum for a PDU whose checksum field is zero.
pub fn compute_packet_checksum(ospf_bytes : Bytes) -> Int32 {
  ospf_checksum(ospf_bytes)
}

///|
/// Changes only authentication bytes. With RFC 2328's correct checksum scope,
/// such a change never invalidates Null or simple-password packets.
pub fn replace_authentication_for_test(
  pdu : Bytes,
  authentication : Bytes,
) -> Bytes {
  let writer = @bytes.ByteWriter::new()
  writer.bytes(
    match @bytes.from_view(pdu, 0, 16) {
      Some(value) => value
      None => Bytes::make(0, b'\x00')
    },
  )
  writer.bytes(authentication)
  writer.bytes(
    match @bytes.from_view(pdu, 24, pdu.length()) {
      Some(value) => value
      None => Bytes::make(0, b'\x00')
    },
  )
  writer.to_bytes()
}

///|
/// Stored Fletcher checksum of a complete LSA (header included), or `None` when
/// the LSA is too short to carry one.
pub fn lsa_stored_checksum(lsa_bytes : Bytes) -> Int32? {
  if lsa_bytes.length() < 20 {
    return None
  }
  Some((lsa_bytes.at(16).to_int() << 8) | lsa_bytes.at(17).to_int())
}

///|
/// Computes the Fletcher checksum an LSA should carry. RFC 2328 12.1.7: the
/// checksum covers the LSA starting at offset 2 (LS age excluded) through the
/// end of the LSA, with the checksum field itself zeroed.
pub fn compute_lsa_checksum(lsa_bytes : Bytes) -> Int32 raise @bytes.OspfError {
  if lsa_bytes.length() < 20 {
    raise @bytes.Truncated("lsa", 20, lsa_bytes.length())
  }
  let declared = (lsa_bytes.at(18).to_int() << 8) | lsa_bytes.at(19).to_int()
  if declared < 20 || declared > lsa_bytes.length() {
    raise @bytes.InvalidValue(
      "lsa.length",
      "declared " +
      declared.to_string() +
      " outside 20.." +
      lsa_bytes.length().to_string(),
    )
  }
  let body : Array[Byte] = []
  for index in 2..<declared {
    if index == 16 || index == 17 {
      body.push(b'\x00')
    } else {
      body.push(lsa_bytes.at(index))
    }
  }
  fletcher_checksum(Bytes::from_array(body))
}

///|
/// True when the LSA's stored Fletcher checksum matches the recomputation and
/// is not the forbidden zero value (12.1.7).
pub fn verify_lsa_checksum(lsa_bytes : Bytes) -> Bool raise @bytes.OspfError {
  match lsa_stored_checksum(lsa_bytes) {
    None => raise @bytes.Truncated("lsa", 20, lsa_bytes.length())
    Some(stored) =>
      if stored == 0 {
        false
      } else {
        stored == compute_lsa_checksum(lsa_bytes)
      }
  }
}
