///|
test "dotted quad round trip" {
  assert_eq(dotted_quad(0xC0A8AA08), "192.168.170.8")
  assert_eq(dotted_quad(0), "0.0.0.0")
  assert_eq(dotted_quad(0xFFFFFF00), "255.255.255.0")
  assert_eq(parse_dotted_quad("192.168.170.8"), Some(0xC0A8AA08L))
  assert_eq(parse_dotted_quad("0.0.0.0"), Some(0L))
  assert_eq(parse_dotted_quad("255.255.255.255"), Some(4294967295L))
}

///|
test "dotted quad rejects malformed input" {
  assert_eq(parse_dotted_quad(""), None)
  assert_eq(parse_dotted_quad("1.2.3"), None)
  assert_eq(parse_dotted_quad("1.2.3.4.5"), None)
  assert_eq(parse_dotted_quad("256.0.0.1"), None)
  assert_eq(parse_dotted_quad("1.2.3.a"), None)
  assert_eq(parse_dotted_quad("1..3.4"), None)
}

///|
test "hex encoding is lowercase and separable" {
  let bytes = Bytes::from_array([b'\x02', b'\x01', b'\x00', b'\x2C'])
  assert_eq(to_hex(bytes), "0201002c")
  assert_eq(from_hex("0201002c"), Some(bytes))
  assert_eq(from_hex("02:01:00:2c"), Some(bytes))
  assert_eq(from_hex("02 01\n00\t2c"), Some(bytes))
}

///|
test "hex rejects odd length and non-hex characters" {
  assert_eq(from_hex("020"), None)
  assert_eq(from_hex("zz"), None)
  assert_eq(from_hex("0g"), None)
}
