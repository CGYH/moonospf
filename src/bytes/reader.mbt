///|
/// Cursor over an immutable byte buffer.
///
/// All reads are big-endian (network byte order) and bounds checked; a short
/// read raises `OspfError::Truncated` with the field name that was requested.
pub(all) struct ByteReader {
  data : Bytes
  mut pos : Int32
}

///|
pub fn ByteReader::new(data : Bytes) -> ByteReader {
  { data, pos: 0, }
}

///|
pub fn ByteReader::remaining(self : ByteReader) -> Int32 {
  if self.pos < 0 || self.pos > self.data.length() {
    0
  } else {
    self.data.length() - self.pos
  }
}

///|
pub fn ByteReader::position(self : ByteReader) -> Int32 {
  self.pos
}

///|
fn ByteReader::need(
  self : ByteReader,
  field : String,
  count : Int32,
) -> Unit raise OspfError {
  // The cursor is public. Check it before subtracting or indexing, even
  // when the caller has set it directly rather than using skip().
  if self.pos < 0 || self.pos > self.data.length() {
    raise InvalidValue(field, "cursor outside byte buffer")
  }
  if count < 0 {
    raise InvalidValue(field, "negative length")
  }
  let remaining = self.data.length() - self.pos
  if remaining < count {
    raise Truncated(field, count, remaining)
  }
}

///|
pub fn ByteReader::u8(
  self : ByteReader,
  field : String,
) -> Int32 raise OspfError {
  self.need(field, 1)
  let value = self.data.at(self.pos).to_int()
  self.pos = self.pos + 1
  value
}

///|
pub fn ByteReader::u16(
  self : ByteReader,
  field : String,
) -> Int32 raise OspfError {
  self.need(field, 2)
  let hi = self.data.at(self.pos).to_int()
  let lo = self.data.at(self.pos + 1).to_int()
  self.pos = self.pos + 2
  hi * 256 + lo
}

///|
/// Reads a 24-bit unsigned value (used by OSPF metrics and TOS fields).
pub fn ByteReader::u24(
  self : ByteReader,
  field : String,
) -> Int32 raise OspfError {
  self.need(field, 3)
  let b0 = self.data.at(self.pos).to_int()
  let b1 = self.data.at(self.pos + 1).to_int()
  let b2 = self.data.at(self.pos + 2).to_int()
  self.pos = self.pos + 3
  b0 * 65536 + b1 * 256 + b2
}

///|
/// Reads a 32-bit unsigned value as `Int64`. OSPF identifiers (router ID, area
/// ID, link state ID) are 32-bit patterns, not signed numbers, so the value is
/// kept non-negative and formatted separately when rendered.
pub fn ByteReader::u32(
  self : ByteReader,
  field : String,
) -> Int64 raise OspfError {
  self.need(field, 4)
  let b0 = self.data.at(self.pos).to_int64()
  let b1 = self.data.at(self.pos + 1).to_int64()
  let b2 = self.data.at(self.pos + 2).to_int64()
  let b3 = self.data.at(self.pos + 3).to_int64()
  self.pos = self.pos + 4
  ((b0 * 256L + b1) * 256L + b2) * 256L + b3
}

///|
pub fn ByteReader::bytes(
  self : ByteReader,
  field : String,
  count : Int32,
) -> Bytes raise OspfError {
  self.need(field, count)
  let start = self.pos
  self.pos = start + count
  self.data[start:self.pos].to_owned()
}

///|
pub fn ByteReader::skip(
  self : ByteReader,
  field : String,
  count : Int32,
) -> Unit raise OspfError {
  self.need(field, count)
  self.pos = self.pos + count
}

///|
/// Copies the sub-range `[start, end)` of a buffer, or `None` when the range is
/// out of bounds.
pub fn from_view(data : Bytes, start : Int32, end : Int32) -> Bytes? {
  if start < 0 || end < start || end > data.length() {
    return None
  }
  Some(data[start:end].to_owned())
}

///|
/// Big-endian 16-bit read at an absolute offset without creating a reader.
pub fn peek_u16(data : Bytes, offset : Int32) -> Int32? {
  if offset < 0 || offset > data.length() - 2 {
    return None
  }
  Some((data.at(offset).to_int() << 8) | data.at(offset + 1).to_int())
}
