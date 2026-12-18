///|
fn packet_from_hex(hex : String) -> Packet raise @bytes.OspfError {
  let bytes = match @bytes.from_hex(hex) {
    Some(value) => value
    None => raise @bytes.InvalidValue("hex", "malformed test vector")
  }
  decode_packet(bytes, @lsa.DecodeOptions::strict())
}

///|
test "decode captured hello" {
  let packet = packet_from_hex(
    "0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000",
  )
  let header = packet.header()
  assert_eq(header.version, 2)
  assert_eq(header.packet_type.code(), 1)
  assert_eq(header.packet_length, 44)
  assert_eq(@bytes.dotted_quad(header.router_id), "192.168.170.8")
  assert_eq(@bytes.dotted_quad(header.area_id), "0.0.0.1")
  assert_eq(header.auth_type, 0)
  match packet {
    Hello(_, hello) => {
      assert_eq(@bytes.dotted_quad(hello.network_mask), "255.255.255.0")
      assert_eq(hello.hello_interval, 10)
      assert_eq(hello.options, 2)
      assert_eq(hello.router_priority, 1)
      assert_eq(hello.router_dead_interval, 40)
      assert_eq(hello.neighbors.length(), 0)
    }
    _ => fail("expected hello")
  }
}

///|
test "hello re-encodes byte for byte" {
  let hex = "0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000"
  let packet = packet_from_hex(hex)
  assert_eq(@bytes.to_hex(encode_packet(packet)), hex)
}

///|
test "decode captured database description flags" {
  let packet = packet_from_hex(
    "02020020c0a8aa0800000001a0520000000000000000000005dc02074177a97e",
  )
  match packet {
    DatabaseDescription(_, dd) => {
      assert_eq(dd.interface_mtu, 1500)
      assert_eq(dd.options, 2)
      // Flags byte 0x07 sets I, M and MS; the captured packet is a master
      // sending its first DD with the more bit set.
      assert_true(dd.i_bit)
      assert_true(dd.m_bit)
      assert_true(dd.ms_bit)
      assert_eq(dd.dd_sequence, 1098361214)
      assert_eq(dd.lsa_headers.length(), 0)
    }
    _ => fail("expected database description")
  }
}

///|
test "decode captured link state request" {
  let packet = packet_from_hex(
    "02030024c0a8aa0300000001bdc70000000000000000000000000001c0a8aa08c0a8aa08",
  )
  match packet {
    LinkStateRequest(_, requests) => {
      assert_eq(requests.length(), 1)
      assert_eq(requests[0].ls_type, 1)
      assert_eq(@bytes.dotted_quad(requests[0].link_state_id), "192.168.170.8")
      assert_eq(
        @bytes.dotted_quad(requests[0].advertising_router),
        "192.168.170.8",
      )
    }
    _ => fail("expected link state request")
  }
}

///|
test "decode captured link state update with one router-LSA" {
  let packet = packet_from_hex(
    "02040040c0a8aa0800000001961f000000000000000000000000000103e20201c0a8aa08c0a8aa0880000dc32506002402000001c0a8aa00ffffff000300000a",
  )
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
  let hex = "02040040c0a8aa0800000001961f000000000000000000000000000103e20201c0a8aa08c0a8aa0880000dc32506002402000001c0a8aa00ffffff000300000a"
  let packet = packet_from_hex(hex)
  assert_eq(@bytes.to_hex(encode_packet(packet)), hex)
}

///|
test "decode captured link state ack with twelve headers" {
  let hex = "0205011cc0a8aa0800000001e95e0000000000000000000000020201c0a8aa03c0a8aa03800000013a9c00300003020550d41000c0a8aa02800000012a490024000302059479ab00c0a8aa028000000134a5002400030205c0827800c0a8aa0280000001d319002400030205c0a80000c0a8aa02800000013708002400030205c0a80100c0a8aa02800000012c12002400030205c0a8ac00c0a8aa028000000133410024000102059479ab00c0a8aa03800000012eaa002400010205c0827800c0a8aa0380000001cd1e002400010205c0a80000c0a8aa0380000001310d002400010205c0a80100c0a8aa03800000012617002400010205c0a8ac00c0a8aa03800000012d4600240001020550d41000c0a8aa0380000001244e0024"
  let packet = packet_from_hex(hex)
  match packet {
    LinkStateAck(_, headers) => assert_eq(headers.length(), 13)
    _ => fail("expected link state ack")
  }
  assert_eq(@bytes.to_hex(encode_packet(packet)), hex)
}

///|
test "rejects a bad version" {
  let bytes = match
    @bytes.from_hex(
      "0301002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000",
    ) {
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
  let bytes = match
    @bytes.from_hex(
      "0206002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000",
    ) {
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
  let bytes = match
    @bytes.from_hex(
      "0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa080000000000",
    ) {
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
  let packet = packet_from_hex(
    "0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000",
  )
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
    "0201002c0101010100000000000100020000011000000001ffffff00000a0201000000280000000000000000",
  ).unwrap()
  let field = try {
    let _ = decode_packet(wire, @lsa.DecodeOptions::strict())
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(field, "packet.checksum")
}
