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
test "packet checksum verifies a synthetic OSPF update" {
  let hex = "02040040c000020c0000001767a0000000000000000000000000000101c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222"
  match @bytes.from_hex(hex) {
    None => fail("fixture hex must parse")
    Some(bytes) => assert_true(verify_packet_checksum(bytes))
  }
}

///|
test "packet checksum rejects a corrupted byte" {
  let hex = "02040040c000020c0000001767a0000000000000000000000000000101c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222"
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
test "fletcher checksum reproduces the three-router network-LSA" {
  // Independent fixture: DR interface 198.51.100.33/27, three attached routers.
  // The two weighted sums over bytes 2..35 vanish modulo 255 with fd4a.
  let lsa_hex = "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222"
  match @bytes.from_hex(lsa_hex) {
    None => fail("fixture hex must parse")
    Some(bytes) => {
      let computed = compute_lsa_checksum(bytes) catch { _ => -1 }
      assert_eq(computed, 0xFD4A)
      let ok = verify_lsa_checksum(bytes) catch { _ => false }
      assert_true(ok)
    }
  }
}

///|
test "fletcher checksum rejects the forbidden zero value" {
  let lsa_hex = "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222"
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

///|
test "packet checksum treats an odd last byte as the high octet" {
  // With all other fields zero the included words are AuType 1 and 0x7f00.
  let writer = @bytes.ByteWriter::new()
  writer.bytes(Bytes::make(24, 0))
  writer.patch_u16(14, 1)
  writer.u8(0x7f)
  assert_eq(compute_packet_checksum(writer.to_bytes()), 0x80fe)
  writer.patch_u16(12, 0x80fe)
  assert_true(verify_packet_checksum(writer.to_bytes()))
  writer.patch_u16(14, 0)
  assert_false(verify_packet_checksum(writer.to_bytes()))
  assert_false(verify_packet_checksum(Bytes::make(23, 0)))
  assert_eq(compute_packet_checksum(Bytes::make(23, 0)), 0)
}

///|
test "LS checksum excludes only age and rejects short and inconsistent lengths" {
  let wire = @bytes.from_hex(
    "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222",
  ).unwrap()
  let writer = @bytes.ByteWriter::new()
  writer.bytes(wire)
  writer.patch_u16(0, 3600)
  assert_true(verify_lsa_checksum(writer.to_bytes()))
  writer.patch_u16(2, 0x0202)
  assert_false(verify_lsa_checksum(writer.to_bytes()))
  for bad_length in [19, 37, 65535] {
    writer.patch_u16(18, bad_length)
    let field = try {
      let _ = verify_lsa_checksum(writer.to_bytes())
      ""
    } catch {
      error => error.field_name()
    }
    assert_eq(field, "lsa.length")
  }
  let short = Bytes::make(19, 0)
  assert_eq(lsa_stored_checksum(short), None)
  let code = try {
    let _ = verify_lsa_checksum(short)
    ""
  } catch {
    error => error.code()
  }
  assert_eq(code, "truncated")
}
