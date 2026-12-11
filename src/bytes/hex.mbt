///|
/// Formats a 32-bit OSPF identifier (router ID, area ID, link state ID) in the
/// dotted-quad notation used by RFC 2328 field tables.
pub fn dotted_quad(value : Int64) -> String {
  let a = (value >> 24) & 0xFFL
  let b = (value >> 16) & 0xFFL
  let c = (value >> 8) & 0xFFL
  let d = value & 0xFFL
  a.to_string() +
  "." +
  b.to_string() +
  "." +
  c.to_string() +
  "." +
  d.to_string()
}

///|
/// Parses a dotted-quad IPv4 address. Rejects empty parts, non-digits, parts
/// greater than 255 and missing octets.
pub fn parse_dotted_quad(text : String) -> Int64? {
  let parts : Array[String] = []
  let current = StringBuilder()
  for ch in text {
    if ch == '.' {
      parts.push(current.to_string())
      current.reset()
    } else {
      current.write_char(ch)
    }
  }
  parts.push(current.to_string())
  if parts.length() != 4 {
    return None
  }
  let mut value = 0L
  for part in parts {
    if part.length() == 0 || part.length() > 3 {
      return None
    }
    let mut octet = 0L
    for ch in part {
      let code = ch.to_int()
      if code < 48 || code > 57 {
        return None
      }
      octet = octet * 10L + (code - 48).to_int64()
    }
    if octet > 255L {
      return None
    }
    value = value * 256L + octet
  }
  Some(value)
}

///|
/// Lowercase hex with no separators; the canonical fixture encoding.
pub fn to_hex(bytes : Bytes) -> String {
  let digits = "0123456789abcdef"
  let out = StringBuilder()
  for index in 0..<bytes.length() {
    let value = bytes.at(index).to_int()
    out.write_char(digits.at(value / 16).unsafe_to_char())
    out.write_char(digits.at(value % 16).unsafe_to_char())
  }
  out.to_string()
}

///|
fn hex_value(ch : Char) -> Int32? {
  let code = ch.to_int()
  if code >= 48 && code <= 57 {
    Some(code - 48)
  } else if code >= 97 && code <= 102 {
    Some(code - 87)
  } else if code >= 65 && code <= 70 {
    Some(code - 55)
  } else {
    None
  }
}

///|
/// Parses an even-length hex string. Whitespace, `:` and `-` separators are
/// accepted so that captured bytes can be pasted directly.
pub fn from_hex(text : String) -> Bytes? {
  let digits : Array[Int32] = []
  for ch in text {
    if ch == ' ' ||
      ch == '\n' ||
      ch == '\r' ||
      ch == '\t' ||
      ch == ':' ||
      ch == '-' {
      continue
    }
    match hex_value(ch) {
      Some(value) => digits.push(value)
      None => return None
    }
  }
  if digits.length() % 2 != 0 {
    return None
  }
  let out : Array[Byte] = []
  for index in 0..<(digits.length() / 2) {
    out.push((digits[index * 2] * 16 + digits[index * 2 + 1]).to_byte())
  }
  Some(Bytes::from_array(out))
}

///|
/// Escapes a byte string as a lowercase JSON-safe hex string body (no quotes).
pub fn hex_json_body(bytes : Bytes) -> String {
  to_hex(bytes)
}
