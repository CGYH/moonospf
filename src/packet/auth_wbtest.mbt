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
  assert_true(
    match verify_offline_authentication(pdu, 2, Bytes::make(0, b'\x00'), 43) {
      Rejected(_) => true
      _ => false
    },
  )
  let writer = @bytes.ByteWriter::new()
  writer.bytes(pdu)
  writer.bytes(Bytes::make(16, b'\x77'))
  assert_true(
    match
      verify_offline_authentication(
        writer.to_bytes(),
        2,
        Bytes::make(0, b'\x00'),
        42,
      ) {
      CryptographicUnverified(_) => true
      _ => false
    },
  )
  let _ = encode_packet(pdu_from_crypto_with_nonzero_checksum(authentication))
}

///|
fn pdu_from_crypto_with_nonzero_checksum(authentication : Bytes) -> Packet {
  hello_packet(2, authentication)
}

///|
test "reserved auth type and non-zero reserved cryptographic bytes are rejected" {
  let reserved = Bytes::make(8, b'\x00')
  let bad = Bytes::from_array([
    b'\x01', b'\x00', b'\x01', b'\x10', b'\x00', b'\x00', b'\x00', b'\x01',
  ])
  assert_true(
    match verify_auth_outcome(3, reserved) {
      "invalid" => true
      _ => false
    },
  )
  assert_true(
    match verify_auth_outcome(2, bad) {
      "invalid" => true
      _ => false
    },
  )
}

///|
fn verify_auth_outcome(auth_type : Int32, authentication : Bytes) -> String {
  try {
    let _ = verify_offline_authentication(
      Bytes::make(24, b'\x00'),
      auth_type,
      authentication,
      0,
    )
    "not_error"
  } catch {
    @bytes.OspfError::InvalidValue(_, _) => "invalid"
    _ => "other"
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
