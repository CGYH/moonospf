///|
test "internet checksum of a zeroed buffer equals the complement" {
  let zeros = Bytes::make(20, b'\x00')
  assert_eq(internet_checksum(zeros), 0xFFFF)
}

///|
test "internet checksum carries around the 16-bit boundary" {
  let data = Bytes::from_array([b'\xff', b'\xff', b'\xff', b'\xff'])
  assert_eq(internet_checksum(data), 0x0000)
}

///|
test "packet checksum verifies a real captured OSPF update" {
  let hex = "0204003cc0a8aa08000000012f6f000000000000000000000000000100010202c0a8aa08c0a8aa088000000137b70020ffffff00c0a8aa03c0a8aa08"
  match @bytes.from_hex(hex) {
    None => fail("fixture hex must parse")
    Some(bytes) => assert_true(verify_packet_checksum(bytes))
  }
}

///|
test "packet checksum rejects a corrupted byte" {
  let hex = "0204003cc0a8aa08000000012f6f000000000000000000000000000100010202c0a8aa08c0a8aa088000000137b70020ffffff00c0a8aa03c0a8aa08"
  match @bytes.from_hex(hex) {
    None => fail("fixture hex must parse")
    Some(bytes) => {
      let copy : Array[Byte] = []
      for index in 0..<bytes.length() {
        copy.push(bytes.at(index))
      }
      copy.set(0, b'\x03')
      assert_false(verify_packet_checksum(Bytes::from_array(copy)))
    }
  }
}

///|
test "fletcher checksum reproduces the captured network-LSA" {
  // Network-LSA captured in Wireshark SampleCaptures ospf.cap, stored checksum
  // 0x37b7 (RFC 2328 A.4.3 body, 12.1.7 checksum).
  let lsa_hex = "00010202c0a8aa08c0a8aa088000000137b70020ffffff00c0a8aa03c0a8aa08"
  match @bytes.from_hex(lsa_hex) {
    None => fail("fixture hex must parse")
    Some(bytes) => {
      let computed = compute_lsa_checksum(bytes) catch { _ => -1 }
      assert_eq(computed, 0x37B7)
      let ok = verify_lsa_checksum(bytes) catch { _ => false }
      assert_true(ok)
    }
  }
}

///|
test "fletcher checksum rejects the forbidden zero value" {
  let lsa_hex = "00010202c0a8aa08c0a8aa088000000137b70020ffffff00c0a8aa03c0a8aa08"
  match @bytes.from_hex(lsa_hex) {
    None => fail("fixture hex must parse")
    Some(bytes) => {
      let copy : Array[Byte] = []
      for index in 0..<bytes.length() {
        copy.push(bytes.at(index))
      }
      copy.set(16, b'\x00')
      copy.set(17, b'\x00')
      let ok = verify_lsa_checksum(Bytes::from_array(copy)) catch { _ => true }
      assert_false(ok)
    }
  }
}

///|
test "fletcher checksum refuses a short LSA" {
  let short = Bytes::make(10, b'\x00')
  let outcome = try {
    let _ = compute_lsa_checksum(short)
    "no_error"
  } catch {
    @bytes.OspfError::Truncated(_, _, _) => "truncated"
    _ => "other"
  }
  assert_eq(outcome, "truncated")
}

///|
test "internet checksum folds large buffers without signed overflow" {
  assert_eq(internet_checksum(Bytes::make(131072, 255)), 0)
  assert_eq(internet_checksum(Bytes::make(131073, 255)), 255)
}
