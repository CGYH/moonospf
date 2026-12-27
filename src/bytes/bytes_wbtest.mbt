///|
test "reader decodes big-endian integers" {
  let data = Bytes::from_array([
    b'\x02', b'\x01', b'\x00', b'\x2c', b'\xcb', b'\x00', b'\x71', b'\x4d',
  ])
  let reader = ByteReader::new(data)
  let version = reader.u8("version") catch { _ => -1 }
  let kind = reader.u8("type") catch { _ => -1 }
  let length = reader.u16("length") catch { _ => -1 }
  let router = reader.u32("router_id") catch { _ => -1 }
  assert_eq(version, 2)
  assert_eq(kind, 1)
  assert_eq(length, 44)
  assert_eq(router, 0xCB00714D)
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
  writer.u32(0xCB00714D)
  writer.u24(0xFFFFFF)
  assert_eq(to_hex(writer.to_bytes()), "0201002ccb00714dffffff")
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

///|
test "public cursor positions cannot turn a checked read into an out-of-bounds access" {
  let reader = ByteReader::new(Bytes::make(2, 0))
  for position in [-1, 3, 0x7fffffff] {
    reader.pos = position
    let result = try {
      let _ = reader.u8("field")
      ""
    } catch {
      err => err.code() + "/" + err.field_name()
    }
    assert_eq(result, "invalid_value/field")
    assert_eq(reader.position(), position)
    assert_eq(reader.remaining(), 0)
  }
}

///|
test "byte ranges, partial writes and empty reads honor exact boundaries" {
  let writer = ByteWriter::new()
  writer.u32(0x81000000L)
  writer.patch_u24(1, 0xfedcba)
  let data = writer.to_bytes()
  assert_eq(hex_json_body(data), "81fedcba")
  let reader = ByteReader::new(data)
  assert_eq(reader.u8("flags"), 0x81)
  assert_eq(reader.u24("metric"), 0xfedcba)
  assert_eq(reader.bytes("end", 0), Bytes::make(0, 0))
  assert_eq(from_view(data, 0, 1), Some(Bytes::make(1, 0x81)))
  assert_eq(from_view(data, 1, 0), None)
  assert_eq(from_view(data, -1, 0), None)
  assert_eq(from_view(data, 2, 5), None)
  assert_eq(from_hex("81-FE\rDC:BA"), Some(data))
}

///|
test "protocol errors have stable diagnostics and never expose input bytes" {
  let errors : Array[(OspfError, String, String, String)] = [
    (
      Truncated("data", 2, 1),
      "truncated",
      "data",
      "truncated data: need 2 bytes, have 1",
    ),
    (
      InvalidValue("field", "range"),
      "invalid_value",
      "field",
      "invalid field: range",
    ),
    (
      ChecksumMismatch("lsa"),
      "checksum_mismatch",
      "lsa",
      "checksum mismatch: lsa",
    ),
    (Unsupported("flag"), "unsupported", "flag", "unsupported: flag"),
  ]
  for (err, code, field, message) in errors {
    assert_eq(err.code(), code)
    assert_eq(err.field_name(), field)
    assert_eq(err.message(), message)
  }
}
