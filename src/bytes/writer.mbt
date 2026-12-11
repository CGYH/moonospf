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
  if offset + 1 < self.buf.length() {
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
  if offset + 2 < self.buf.length() {
    self.buf.set(offset, ((value >> 16) & 0xFF).to_byte())
    self.buf.set(offset + 1, ((value >> 8) & 0xFF).to_byte())
    self.buf.set(offset + 2, (value & 0xFF).to_byte())
  }
}
