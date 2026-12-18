///|
fn hello_packet(auth_type : Int32, authentication : Bytes) -> Packet {
  let header : PacketHeader = {
    version: 2,
    packet_type: Hello,
    packet_length: 44,
    router_id: 0x01010101L,
    area_id: 0,
    checksum: 0,
    auth_type,
    authentication,
  }
  Hello(header, {
    network_mask: 0xffffff00L,
    hello_interval: 10,
    options: 2,
    router_priority: 1,
    router_dead_interval: 40L,
    designated_router: 0,
    backup_designated_router: 0,
    neighbors: [],
  })
}

///|
test "simple password offline verification uses eight octets and RFC checksum scope" {
  let password = Bytes::from_array([
    b'\x01', b'\x23', b'\x45', b'\x67', b'\x89', b'\xab', b'\xcd', b'\xef',
  ])
  let pdu = encode_packet(hello_packet(1, password))
  assert_true(
    match verify_offline_authentication(pdu, 1, password, 0) {
      Authenticated => true
      _ => false
    },
  )
  assert_true(
    match verify_offline_authentication(pdu, 1, Bytes::make(8, b'\x00'), 0) {
      Rejected(_) => true
      _ => false
    },
  )
  assert_true(
    match verify_offline_authentication(pdu, 0, password, 0) {
      Rejected(_) => true
      _ => false
    },
  )
  assert_true(
    @checksum.verify_packet_checksum(pdu) ==
    replace_authentication_checksum_is_stable(pdu),
  )
}

///|
fn replace_authentication_checksum_is_stable(pdu : Bytes) -> Bool {
  let changed = @checksum.replace_authentication_for_test(
    pdu,
    Bytes::make(8, b'\xff'),
  )
  @checksum.verify_packet_checksum(changed)
}

///|
test "cryptographic fields cover replay and digest length but never claim MD5 verification" {
  let authentication = Bytes::from_array([
    b'\x00', b'\x00', b'\x07', b'\x10', b'\x00', b'\x00', b'\x00', b'\x2a',
  ])
  let pdu = encode_packet(hello_packet(2, authentication))
  let fields = cryptographic_fields(authentication)
  assert_eq(fields.key_id, 7)
  assert_eq(fields.auth_data_len, 16)
  assert_eq(fields.sequence, 42)
  // Change one condition at a time, keeping the rest of the wire image valid.
  let writer = @bytes.ByteWriter::new()
  writer.bytes(pdu)
  writer.bytes(Bytes::make(16, 0x77))
  let full = writer.to_bytes()
  let empty = Bytes::make(0, 0)
  assert_true(
    verify_offline_authentication(full, 2, empty, 42)
    is CryptographicUnverified(_),
  )
  assert_true(
    verify_offline_authentication(full, 2, empty, 43)
    is Rejected("cryptographic sequence number decreased"),
  )
  assert_true(
    verify_offline_authentication(pdu, 2, empty, 42)
    is Rejected("appended digest length does not match Auth Data Len"),
  )
  writer.patch_u16(12, 1)
  assert_true(
    verify_offline_authentication(writer.to_bytes(), 2, empty, 42)
    is Rejected("cryptographic checksum field must be zero"),
  )
}

///|
test "reserved auth type and non-zero reserved cryptographic bytes are rejected" {
  let fields = @bytes.from_hex("0000011000000001").unwrap()
  let valid = encode_packet(hello_packet(2, fields))
  for
    (offset, value, expected) in [
      (14, 3, "packet.auth_type"),
      (16, 256, "packet.auth.reserved"),
      (18, 256, "packet.auth.data_len"),
    ] {
    let writer = @bytes.ByteWriter::new()
    writer.bytes(valid)
    writer.patch_u16(offset, value)
    let field = try {
      let _ = verify_offline_authentication(
        writer.to_bytes(),
        2,
        Bytes::make(0, 0),
        0,
      )
      ""
    } catch {
      error => error.field_name()
    }
    assert_eq(field, expected)
  }
}

///|
test "simple password encoding and decoding round trips exactly" {
  let password = Bytes::from_array([
    b'\x61', b'\x62', b'\x63', b'\x64', b'\x65', b'\x66', b'\x67', b'\x68',
  ])
  let pdu = encode_packet(hello_packet(1, password))
  let decoded = decode_packet(pdu, @lsa.DecodeOptions::strict())
  assert_eq(@bytes.to_hex(encode_packet(decoded)), @bytes.to_hex(pdu))
}
