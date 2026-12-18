///|
test "reader decodes big-endian integers" {
  let data = Bytes::from_array([
    b'\x02', b'\x01', b'\x00', b'\x2c', b'\xc0', b'\xa8', b'\xaa', b'\x08',
  ])
  let reader = ByteReader::new(data)
  let version = reader.u8("version") catch { _ => -1 }
  let kind = reader.u8("type") catch { _ => -1 }
  let length = reader.u16("length") catch { _ => -1 }
  let router = reader.u32("router_id") catch { _ => -1 }
  assert_eq(version, 2)
  assert_eq(kind, 1)
  assert_eq(length, 44)
  assert_eq(router, 0xC0A8AA08)
  assert_eq(reader.remaining(), 0)
}

///|
test "reader decodes 24-bit values" {
  let reader = ByteReader::new(Bytes::from_array([b'\x00', b'\x00', b'\x0a']))
  let value = reader.u24("metric") catch { _ => -1 }
  assert_eq(value, 10)
  let max = ByteReader::new(Bytes::from_array([b'\xff', b'\xff', b'\xff']))
  let max_value = max.u24("metric") catch { _ => -1 }
  assert_eq(max_value, 0xFFFFFF)
}

///|
test "reader reports truncation with the requested field" {
  let reader = ByteReader::new(Bytes::from_array([b'\x01']))
  let outcome = try {
    let _ = reader.u32("router_id")
    "no_error"
  } catch {
    OspfError::Truncated(field, need, have) =>
      field + "/" + need.to_string() + "/" + have.to_string()
    _ => "other_error"
  }
  assert_eq(outcome, "router_id/4/1")
}

///|
test "reader rejects negative counts" {
  let reader = ByteReader::new(Bytes::from_array([b'\x01', b'\x02']))
  let outcome = try {
    let _ = reader.bytes("body", -1)
    "no_error"
  } catch {
    OspfError::InvalidValue(_, _) => "invalid"
    _ => "other"
  }
  assert_eq(outcome, "invalid")
}

///|
test "reader slice copies bytes and advances" {
  let reader = ByteReader::new(Bytes::from_array([b'\xaa', b'\xbb', b'\xcc']))
  let slice = reader.bytes("slice", 2) catch { _ => Bytes::make(0, b'\x00') }
  assert_eq(to_hex(slice), "aabb")
  assert_eq(reader.remaining(), 1)
  reader.skip("rest", 1) catch {
    _ => ()
  }
  assert_eq(reader.remaining(), 0)
}

///|
test "writer produces big-endian output" {
  let writer = ByteWriter::new()
  writer.u8(2)
  writer.u8(1)
  writer.u16(44)
  writer.u32(0xC0A8AA08)
  writer.u24(0xFFFFFF)
  assert_eq(to_hex(writer.to_bytes()), "0201002cc0a8aa08ffffff")
  assert_eq(writer.length(), 11)
}

///|
test "writer patch updates a written length field" {
  let writer = ByteWriter::new()
  writer.u16(0)
  writer.u8(7)
  writer.patch_u16(0, 3)
  assert_eq(to_hex(writer.to_bytes()), "000307")
}

///|
test "writer masks out-of-range values" {
  let writer = ByteWriter::new()
  writer.u8(0x1FF)
  writer.u16(0x10001)
  assert_eq(to_hex(writer.to_bytes()), "ff0001")
}

///|
test "peek avoids overflowing a large offset" {
  assert_eq(peek_u16(Bytes::make(2, 0), 0x7fffffff), None)
}

///|
test "writer ignores invalid patch offsets without wraparound" {
  let writer = ByteWriter::new()
  writer.u32(0x01020304L)
  for offset in [-1, 3, 0x7fffffff] {
    writer.patch_u16(offset, 0)
    writer.patch_u24(offset, 0)
  }
  assert_eq(to_hex(writer.to_bytes()), "01020304")
}
