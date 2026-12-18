///|
/// Growable big-endian writer used by every encoder.
pub(all) struct ByteWriter {
  buf : Array[Byte]
}

///|
pub fn ByteWriter::new() -> ByteWriter {
  { buf: [], }
}

///|
pub fn ByteWriter::u8(self : ByteWriter, value : Int32) -> Unit {
  self.buf.push((value & 0xFF).to_byte())
}

///|
pub fn ByteWriter::u16(self : ByteWriter, value : Int32) -> Unit {
  self.buf.push(((value >> 8) & 0xFF).to_byte())
  self.buf.push((value & 0xFF).to_byte())
}

///|
/// Writes a 24-bit unsigned value; values outside the range are masked.
pub fn ByteWriter::u24(self : ByteWriter, value : Int32) -> Unit {
  self.buf.push(((value >> 16) & 0xFF).to_byte())
  self.buf.push(((value >> 8) & 0xFF).to_byte())
  self.buf.push((value & 0xFF).to_byte())
}

///|
pub fn ByteWriter::u32(self : ByteWriter, value : Int64) -> Unit {
  self.buf.push(((value >> 24) & 0xFFL).to_byte())
  self.buf.push(((value >> 16) & 0xFFL).to_byte())
  self.buf.push(((value >> 8) & 0xFFL).to_byte())
  self.buf.push((value & 0xFFL).to_byte())
}

///|
pub fn ByteWriter::bytes(self : ByteWriter, value : Bytes) -> Unit {
  for index in 0..<value.length() {
    self.buf.push(value.at(index))
  }
}

///|
pub fn ByteWriter::length(self : ByteWriter) -> Int32 {
  self.buf.length()
}

///|
pub fn ByteWriter::to_bytes(self : ByteWriter) -> Bytes {
  Bytes::from_array(self.buf)
}

///|
/// Patches a big-endian 16-bit field that was already written.
pub fn ByteWriter::patch_u16(
  self : ByteWriter,
  offset : Int32,
  value : Int32,
) -> Unit {
  if offset >= 0 && offset <= self.buf.length() - 2 {
    self.buf.set(offset, ((value >> 8) & 0xFF).to_byte())
    self.buf.set(offset + 1, (value & 0xFF).to_byte())
  }
}

///|
/// Patches a big-endian 24-bit field that was already written.
pub fn ByteWriter::patch_u24(
  self : ByteWriter,
  offset : Int32,
  value : Int32,
) -> Unit {
  if offset >= 0 && offset <= self.buf.length() - 3 {
    self.buf.set(offset, ((value >> 16) & 0xFF).to_byte())
    self.buf.set(offset + 1, ((value >> 8) & 0xFF).to_byte())
    self.buf.set(offset + 2, (value & 0xFF).to_byte())
  }
}

///|
/// Protocol encoders check field widths before using the low-level writer,
/// whose numeric operations intentionally retain only the low bits.
pub fn check_uint(
  field : String,
  value : Int32,
  maximum : Int32,
) -> Unit raise OspfError {
  if value < 0 || value > maximum {
    raise InvalidValue(field, "outside unsigned field range")
  }
}

///|
pub fn check_u32(field : String, value : Int64) -> Unit raise OspfError {
  if value < 0 || value > 0xffffffffL {
    raise InvalidValue(field, "outside unsigned 32-bit range")
  }
}
