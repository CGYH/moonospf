// Independent wire vectors for area 23. The DR at 198.51.100.33/27
// has Router ID 192.0.2.12. Its update contains a second, unnumbered link.
// Expected checksums are fixed test inputs, never filled by encode_packet.

///|
const WIRE_HELLO : String = "0201002cc000020c00000017c43600000000000000000000ffffffe0000722c80000001dc6336421c6336422"

///|
const WIRE_DD : String = "02020020c000020c00000017f5d60000000000000000000023dc2207ffffffff"

///|
const WIRE_LSR : String = "02030030c000020c00000017b8bb0000000000000000000000000001c0000222c000022200000003cb007180c0000222"

///|
const WIRE_LSU : String = "02040050c000020c000000175d9a000000000000000000000000000101c92201c000020cc000020c800000119453003403000002c6336421c63364210201001504000020c00002220000006301000008"

///|
const WIRE_ACK : String = "0205011cc000020c0000001712b80000000000000000000001c92201c000020cc000020c800000119453003401c92202c6336421c000020c80000011fd4a002401c92203cb007100c000020c800000111d09001c01c92203cb007110c000020c80000011868e001c01c92203cb007120c000020c80000011ef14001c01c92203cb007130c000020c800000115999001c01c92203cb007140c000020c80000011c21f001c01c92203cb007150c000020c800000112ca4001c01c92203cb007160c000020c80000011952a001c01c92203cb007170c000020c80000011feaf001c01c92203cb007180c000020c800000116835001c01c92203cb007190c000020c80000011d1ba001c01c92203cb0071a0c000020c800000113b40001c"

///|
fn packet_from_hex(hex : String) -> Packet raise @bytes.OspfError {
  let bytes = match @bytes.from_hex(hex) {
    Some(value) => value
    None => raise @bytes.InvalidValue("hex", "malformed test vector")
  }
  decode_packet(bytes, @lsa.DecodeOptions::strict())
}

///|
test "decode synthetic hello" {
  let packet = packet_from_hex(WIRE_HELLO)
  let header = packet.header()
  assert_eq(header.version, 2)
  assert_eq(header.packet_type.code(), 1)
  assert_eq(header.packet_length, 44)
  assert_eq(@bytes.dotted_quad(header.router_id), "192.0.2.12")
  assert_eq(@bytes.dotted_quad(header.area_id), "0.0.0.23")
  assert_eq(header.auth_type, 0)
  match packet {
    Hello(_, hello) => {
      assert_eq(@bytes.dotted_quad(hello.network_mask), "255.255.255.224")
      assert_eq(hello.hello_interval, 7)
      assert_eq(hello.options, 0x22)
      assert_eq(hello.router_priority, 200)
      assert_eq(hello.router_dead_interval, 29)
      assert_eq(@bytes.dotted_quad(hello.designated_router), "198.51.100.33")
      assert_eq(
        @bytes.dotted_quad(hello.backup_designated_router),
        "198.51.100.34",
      )
      assert_eq(hello.neighbors.length(), 0)
    }
    _ => fail("expected hello")
  }
}

///|
test "hello re-encodes byte for byte" {
  let hex = WIRE_HELLO
  let packet = packet_from_hex(hex)
  assert_eq(@bytes.to_hex(encode_packet(packet)), hex)
}

///|
test "decode synthetic database description flags" {
  let packet = packet_from_hex(WIRE_DD)
  match packet {
    DatabaseDescription(_, dd) => {
      assert_eq(dd.interface_mtu, 9180)
      assert_eq(dd.options, 0x22)
      // The master's first DD sets I, M and MS in the low three bits.
      assert_true(dd.i_bit)
      assert_true(dd.m_bit)
      assert_true(dd.ms_bit)
      assert_eq(dd.dd_sequence, 0xffffffffL)
      assert_eq(dd.lsa_headers.length(), 0)
      assert_eq(@bytes.to_hex(encode_packet(packet)), WIRE_DD)
    }
    _ => fail("expected database description")
  }
}

///|
test "decode synthetic link state request" {
  let packet = packet_from_hex(WIRE_LSR)
  match packet {
    LinkStateRequest(_, requests) => {
      assert_eq(requests.length(), 2)
      assert_eq(requests[0].ls_type, 1)
      assert_eq(@bytes.dotted_quad(requests[0].link_state_id), "192.0.2.34")
      assert_eq(
        @bytes.dotted_quad(requests[0].advertising_router),
        "192.0.2.34",
      )
      assert_eq(requests[1].ls_type, 3)
      assert_eq(@bytes.dotted_quad(requests[1].link_state_id), "203.0.113.128")
      assert_eq(@bytes.to_hex(encode_packet(packet)), WIRE_LSR)
    }
    _ => fail("expected link state request")
  }
}

///|
test "decode synthetic link state update with one router-LSA" {
  let packet = packet_from_hex(WIRE_LSU)
  match packet {
    LinkStateUpdate(_, update) => {
      assert_eq(update.lsa_count, 1)
      assert_eq(update.lsas.length(), 1)
      assert_eq(update.lsas[0].header.ls_type.code(), 1)
      assert_eq(update.lsas[0].header.ls_type.name(), "router")
    }
    _ => fail("expected link state update")
  }
}

///|
test "link state update re-encodes byte for byte" {
  let hex = WIRE_LSU
  let packet = packet_from_hex(hex)
  assert_eq(@bytes.to_hex(encode_packet(packet)), hex)
}

///|
test "decode synthetic link state ack with thirteen headers" {
  let hex = WIRE_ACK
  let packet = packet_from_hex(hex)
  match packet {
    LinkStateAck(_, headers) => {
      assert_eq(headers.length(), 13)
      assert_eq(headers[0].ls_type.code(), 1)
      assert_eq(headers[1].ls_type.code(), 2)
      assert_eq(headers[12].checksum, 0x3b40)
    }
    _ => fail("expected link state ack")
  }
  assert_eq(@bytes.to_hex(encode_packet(packet)), hex)
}

///|
test "rejects a bad version" {
  let bytes = match @bytes.from_hex("03" + WIRE_HELLO[2:].to_owned()) {
    Some(value) => value
    None => fail("fixture hex must parse")
  }
  let outcome = try {
    let _ = decode_packet(bytes, @lsa.DecodeOptions::lenient())
    "no_error"
  } catch {
    @bytes.OspfError::InvalidValue(field, _) => field
    _ => "other"
  }
  assert_eq(outcome, "packet.version")
}

///|
test "rejects an unknown packet type" {
  let bytes = match @bytes.from_hex("0206" + WIRE_HELLO[4:].to_owned()) {
    Some(value) => value
    None => fail("fixture hex must parse")
  }
  let outcome = try {
    let _ = decode_packet(bytes, @lsa.DecodeOptions::lenient())
    "no_error"
  } catch {
    @bytes.OspfError::Unsupported(kind) => kind
    _ => "other"
  }
  assert_eq(outcome, "packet.type.6")
}

///|
test "strict length rejects trailing bytes" {
  let bytes = match @bytes.from_hex(WIRE_HELLO + "00") {
    Some(value) => value
    None => fail("fixture hex must parse")
  }
  let outcome = try {
    let _ = decode_packet(bytes, @lsa.DecodeOptions::strict())
    "no_error"
  } catch {
    @bytes.OspfError::InvalidValue(field, _) => field
    _ => "other"
  }
  assert_eq(outcome, "packet.length")
}

///|
test "truncated header reports the missing field" {
  let bytes = Bytes::make(20, b'\x00')
  let outcome = try {
    let _ = decode_packet(bytes, @lsa.DecodeOptions::lenient())
    "no_error"
  } catch {
    @bytes.OspfError::Truncated(field, _, _) => field
    _ => "other"
  }
  assert_eq(outcome, "packet.header")
}

///|
test "oversized Hello cannot wrap the 16-bit packet length" {
  let packet = packet_from_hex(WIRE_HELLO)
  match packet {
    Hello(header, hello) => {
      let oversized = Packet::Hello(header, {
        ..hello,
        neighbors: Array::make(16373, 1L),
      })
      let field = try {
        let _ = encode_packet(oversized)
        ""
      } catch {
        error => error.field_name()
      }
      assert_eq(field, "packet.length")
    }
    _ => fail("expected Hello")
  }
}

///|
test "packet encoder validates body tags and integer widths" {
  let example = hello_packet(0, Bytes::make(8, 0))
  if example is Hello(header, hello) {
    let bad : Array[Packet] = [
      Hello({ ..header, packet_type: LinkStateAck, }, hello),
      Hello({ ..header, version: 3, }, hello),
      Hello(header, { ..hello, router_priority: 256, }),
      Hello(header, { ..hello, neighbors: [-1L], }),
    ]
    for packet in bad {
      let rejected = try {
        let _ = encode_packet(packet)
        false
      } catch {
        _ => true
      }
      assert_true(rejected)
    }
  } else {
    fail("expected test Hello")
  }
}

///|
test "offline Null auth rejects extra bytes even when the declared PDU checksum matches" {
  let writer = @bytes.ByteWriter::new()
  writer.bytes(encode_packet(hello_packet(0, Bytes::make(8, 0))))
  writer.u8(1)
  let verdict = verify_offline_authentication(
    writer.to_bytes(),
    0,
    Bytes::make(0, 0),
    0,
  )
  assert_true(verdict is Rejected(_))
}

///|
test "strict decode requires a zero cryptographic checksum" {
  let wire = @bytes.from_hex(
    "0201002cc000020b00000017000100020000011000000001ffffffc00009021100000024c000020bc000020c",
  ).unwrap()
  let field = try {
    let _ = decode_packet(wire, @lsa.DecodeOptions::strict())
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(field, "packet.checksum")
}

///|
fn packet_body(kind : Int32, body : Bytes) -> Bytes {
  let writer = @bytes.ByteWriter::new()
  writer.u8(2)
  writer.u8(kind)
  writer.u16(body.length() + 24)
  writer.u32(0xc000020cL)
  writer.u32(23)
  writer.bytes(Bytes::make(12, 0))
  writer.bytes(body)
  writer.patch_u16(12, @checksum.compute_packet_checksum(writer.to_bytes()))
  writer.to_bytes()
}

///|
fn packet_error(
  wire : Bytes,
  options~ : @lsa.DecodeOptions = @lsa.DecodeOptions::strict(),
) -> String {
  try {
    let _ = decode_packet(wire, options)
    ""
  } catch {
    error => error.field_name()
  }
}

///|
test "all five wire examples reject every truncated prefix and handle trailing data per mode" {
  let lenient_with_checksum : @lsa.DecodeOptions = {
    strict_length: false,
    verify_checksum: true,
  }
  let names = [
    "hello", "database_description", "link_state_request", "link_state_update", "link_state_ack",
  ]
  for index, hex in [WIRE_HELLO, WIRE_DD, WIRE_LSR, WIRE_LSU, WIRE_ACK] {
    let wire = @bytes.from_hex(hex).unwrap()
    for n in 0..<wire.length() {
      let prefix = wire[0:n].to_owned()
      assert_true(packet_error(prefix) != "")
      assert_true(
        packet_error(prefix, options=@lsa.DecodeOptions::lenient()) != "",
      )
    }
    let extra = wire + Bytes::make(7, 0xff)
    assert_eq(packet_error(extra), "packet.length")
    let parsed = decode_packet(extra, lenient_with_checksum)
    assert_eq(parsed.type_name(), names[index])
    assert_eq(encode_packet(parsed), wire)
  }
}

///|
test "body alignment errors and LSU count mismatches are located despite valid outer checksum" {
  for
    (kind, size, field) in [
      (1, 21, "hello.neighbors"),
      (2, 9, "dd.lsa_headers"),
      (3, 13, "lsr.entries"),
      (4, 23, "lsu.lsa_header"),
      (4, 24, "lsu.lsa_length"),
      (5, 21, "ack.lsa_headers"),
    ] {
    let data = packet_body(kind, Bytes::make(size, 0))
    assert_true(@checksum.verify_packet_checksum(data))
    assert_eq(packet_error(data), field)
  }
  let original = @bytes.from_hex(WIRE_LSU).unwrap()
  for count in [0L, 2L, 0xffffffffL] {
    let writer = @bytes.ByteWriter::new()
    writer.u32(count)
    writer.bytes(original[28:].to_owned())
    assert_eq(packet_error(packet_body(4, writer.to_bytes())), "lsu.lsa_count")
  }
  let corrupt = original[24:].to_owned().to_array()
  corrupt[20] = 0
  corrupt[21] = 0
  assert_eq(packet_error(packet_body(4, Bytes::from_array(corrupt))), "lsa")
  corrupt[22] = 0xff
  assert_eq(
    packet_error(packet_body(4, Bytes::from_array(corrupt))),
    "lsu.lsa_length",
  )
}

///|
test "DD flags that cannot be represented are rejected in strict mode, unknown options survive" {
  let invalid = packet_body(2, @bytes.from_hex("05dcff8800000000").unwrap())
  assert_eq(packet_error(invalid), "dd.flags")
  let diagnostic = decode_packet(invalid, @lsa.DecodeOptions::lenient())
  assert_eq(diagnostic.type_name(), "database_description")
  let valid = packet_body(2, @bytes.from_hex("05dcff0700000000").unwrap())
  assert_eq(
    encode_packet(decode_packet(valid, @lsa.DecodeOptions::strict())),
    valid,
  )
}

///|
test "DD and Ack embedded headers reject forbidden checksum and impossible LSA lengths" {
  let lsu = @bytes.from_hex(WIRE_LSU).unwrap()
  let header = lsu[28:48].to_owned()
  for typ in [2, 5] {
    let prefix = if typ == 2 {
      @bytes.from_hex("05dc02010000ff00").unwrap()
    } else {
      Bytes::make(0, 0)
    }
    let ok = packet_body(typ, prefix + header)
    let decoded = decode_packet(ok, @lsa.DecodeOptions::strict())
    assert_eq(encode_packet(decoded), ok)
    for
      (offset, value, expected) in [
        (16, 0, "lsa.checksum"),
        (18, 20, "lsa.length"),
        (18, 28, "lsa.length"),
        (18, 51, "lsa.length"),
        (6, 0x02ff, "lsa.link_state_id"),
      ] {
      let writer = @bytes.ByteWriter::new()
      writer.bytes(header)
      writer.patch_u16(offset, value)
      let malformed = packet_body(typ, prefix + writer.to_bytes())
      assert_eq(packet_error(malformed), expected)
      let diagnostic = decode_packet(malformed, @lsa.DecodeOptions::lenient())
      let field = try {
        let _ = encode_packet(diagnostic)
        ""
      } catch {
        error => error.field_name()
      }
      assert_eq(field, expected)
    }
  }
}

///|
test "largest representable Hello fits and oversized aggregate LSU fails before narrowing" {
  let hello_packet = packet_from_hex(WIRE_HELLO)
  if hello_packet is Hello(h, b) {
    let wire = encode_packet(
      Hello(h, { ..b, neighbors: Array::make(16372, 0xffffffffL), }),
    )
    assert_eq(wire.length(), 65532)
    assert_true(@checksum.verify_packet_checksum(wire))
    assert_eq(
      encode_packet(decode_packet(wire, @lsa.DecodeOptions::strict())),
      wire,
    )
  } else {
    fail("expected Hello")
  }
  let update = packet_from_hex(WIRE_LSU)
  if update is LinkStateUpdate(h, b) {
    let huge : @lsa.Lsa = {
      header: { ..b.lsas[0].header, ls_type: @lsa.LsaType::Other(9), },
      body: @lsa.LsaBody::Unknown(Bytes::make(32760, 0)),
    }
    let field = try {
      let _ = encode_packet(
        LinkStateUpdate(h, { lsa_count: 2, lsas: [huge, huge], }),
      )
      ""
    } catch {
      error => error.field_name()
    }
    assert_eq(field, "packet.length")
  } else {
    fail("expected LSU")
  }
}

///|
test "packet header minimum, body checksum and nominal widths are independent checks" {
  let wire = @bytes.from_hex(WIRE_HELLO).unwrap()
  let copy = wire.to_array()
  copy[3] = 23
  assert_eq(packet_error(Bytes::from_array(copy)), "packet.length")
  copy[3] = 44
  copy[24] = 0
  assert_eq(packet_error(Bytes::from_array(copy)), "packet")
  for (raw, field) in [(WIRE_LSR, "lsr.ls_type"), (WIRE_DD, "dd.sequence")] {
    let invalid = match packet_from_hex(raw) {
      LinkStateRequest(h, entries) =>
        Packet::LinkStateRequest(h, [{ ..entries[0], ls_type: 0x100000000L, }])
      DatabaseDescription(h, dd) =>
        Packet::DatabaseDescription(h, { ..dd, dd_sequence: -1L, })
      _ => fail("unexpected example")
    }
    let err = try {
      let _ = encode_packet(invalid)
      ""
    } catch {
      error => error.field_name()
    }
    assert_eq(err, field)
  }
}
