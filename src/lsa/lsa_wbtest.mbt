///|
fn lsa_from_hex(hex : String) -> Lsa raise @bytes.OspfError {
  let bytes = match @bytes.from_hex(hex) {
    Some(value) => value
    None => raise @bytes.InvalidValue("hex", "malformed test vector")
  }
  decode_lsa(bytes, DecodeOptions::strict())
}

///|
test "decode captured network-LSA fields" {
  let lsa = lsa_from_hex(
    "00010202c0a8aa08c0a8aa088000000137b70020ffffff00c0a8aa03c0a8aa08",
  )
  assert_eq(lsa.header.ls_age, 1)
  assert_eq(lsa.header.options, 2)
  assert_eq(lsa.header.ls_type.code(), 2)
  assert_eq(@bytes.dotted_quad(lsa.header.link_state_id), "192.168.170.8")
  assert_eq(@bytes.dotted_quad(lsa.header.advertising_router), "192.168.170.8")
  assert_eq(lsa.header.sequence, 0x80000001)
  assert_eq(lsa.header.checksum, 0x37B7)
  assert_eq(lsa.header.length, 32)
  match lsa.body {
    Network(network) => {
      assert_eq(@bytes.dotted_quad(network.network_mask), "255.255.255.0")
      assert_eq(network.attached_routers.length(), 2)
      assert_eq(
        @bytes.dotted_quad(network.attached_routers[0]),
        "192.168.170.3",
      )
      assert_eq(
        @bytes.dotted_quad(network.attached_routers[1]),
        "192.168.170.8",
      )
    }
    _ => fail("expected a network-LSA")
  }
}

///|
test "network-LSA re-encodes byte for byte" {
  let hex = "00010202c0a8aa08c0a8aa088000000137b70020ffffff00c0a8aa03c0a8aa08"
  let lsa = lsa_from_hex(hex)
  assert_eq(@bytes.to_hex(encode_lsa(lsa)), hex)
}

///|
test "decode captured router-LSA and check link kinds" {
  // Router-LSA from ospf.cap index 22 (192.168.170.8), 36 bytes, one transit
  // link to the network 192.168.170.8 with metric 10.
  let hex = "00010201c0a8aa08c0a8aa0880000dc4af57002402000001c0a8aa08c0a8aa080200000a"
  let lsa = lsa_from_hex(hex)
  assert_eq(lsa.header.ls_type.code(), 1)
  assert_eq(lsa.header.checksum, 0xaf57)
  assert_eq(@bytes.to_hex(encode_lsa(lsa)), hex)
  match lsa.body {
    Router(router) => {
      // flags byte 0x02 is the E-bit (AS boundary router) per A.4.2.
      assert_false(router.v_bit)
      assert_true(router.e_bit)
      assert_false(router.b_bit)
      assert_eq(router.links.length(), 1)
      assert_eq(router.links[0].kind.code(), 2)
      assert_eq(@bytes.dotted_quad(router.links[0].link_id), "192.168.170.8")
      assert_eq(@bytes.dotted_quad(router.links[0].link_data), "192.168.170.8")
      assert_eq(router.links[0].metric, 10)
    }
    _ => fail("expected a router-LSA")
  }
}

///|
test "checksum gate runs before body interpretation" {
  // Flipping a body byte keeps the length correct but invalidates the Fletcher
  // checksum, so strict decoding must report the checksum, not a body error.
  let bytes = match
    @bytes.from_hex(
      "00010201c0a8aa08c0a8aa0880000dc4af57002402000001c0a8aa08c0a8aa080200000a",
    ) {
    Some(value) => value
    None => fail("fixture hex must parse")
  }
  let copy : Array[Byte] = []
  for index in 0..<bytes.length() {
    copy.push(bytes.at(index))
  }
  copy.set(28, b'\x03')
  let outcome = try {
    let _ = decode_lsa(Bytes::from_array(copy), DecodeOptions::strict())
    "no_error"
  } catch {
    @bytes.OspfError::ChecksumMismatch(_) => "checksum"
    _ => "other"
  }
  assert_eq(outcome, "checksum")
}

///|
test "router-LSA rejects a link type outside 1..4" {
  // Build a 36-byte router-LSA by hand with link type 5 and a correct checksum,
  // so the body decoder (not the checksum gate) has to reject it.
  let writer = @bytes.ByteWriter::new()
  writer.u16(0)
  writer.u8(2)
  writer.u8(1)
  writer.u32(0x01010101)
  writer.u32(0x01010101)
  writer.u32(0x80000001)
  writer.u16(0)
  writer.u16(36)
  writer.u8(0)
  writer.u8(0)
  writer.u16(1)
  writer.u32(0x02020202)
  writer.u32(0)
  writer.u8(5)
  writer.u8(0)
  writer.u16(10)
  let raw = writer.to_bytes()
  let checksum = @checksum.compute_lsa_checksum(raw) catch { _ => 0 }
  let patched = @bytes.ByteWriter::new()
  patched.bytes(raw)
  patched.patch_u16(16, checksum)
  let outcome = try {
    let _ = decode_lsa(patched.to_bytes(), DecodeOptions::strict())
    "no_error"
  } catch {
    @bytes.OspfError::InvalidValue(field, _) => field
    _ => "other"
  }
  assert_eq(outcome, "router.link_type")
}

///|
test "unknown LSA type is preserved verbatim" {
  // Type 9 (Opaque, RFC 2370) is out of P0; it must round-trip untouched.
  let body = "00112233445566778899aabbccdd"
  let reader = Bytes::from_array([])
  let _ = reader
  let writer = @bytes.ByteWriter::new()
  writer.u16(0)
  writer.u8(0)
  writer.u8(9)
  writer.u32(0x01010101)
  writer.u32(0x02020202)
  writer.u32(0x80000001)
  writer.u16(0)
  writer.u16(20 + 14)
  writer.bytes(
    match @bytes.from_hex(body) {
      Some(v) => v
      None => Bytes::make(0, b'\x00')
    },
  )
  let bytes = writer.to_bytes()
  let lsa = decode_lsa(bytes, DecodeOptions::lenient())
  match lsa.body {
    Unknown(raw) => assert_eq(@bytes.to_hex(raw), body)
    _ => fail("expected unknown body")
  }
  let reencoded = encode_lsa(lsa)
  assert_eq(reencoded.length(), bytes.length())
}

///|
test "A.4.4 one extra TOS metric is four bytes for Type 3 and Type 4" {
  for code in [3, 4] {
    let mask = if code == 3 { 0xffffff00L } else { 0L }
    let lsa : Lsa = {
      header: {
        ls_age: 1,
        options: 2,
        ls_type: LsaType::from_code(code),
        link_state_id: 0x01010101L,
        advertising_router: 0x02020202L,
        sequence: 0x80000001L,
        checksum: 0,
        length: 0,
      },
      body: Summary({
        network_mask: mask,
        metric: 17,
        tos_blocks: [@bytes.from_hex("04000009").unwrap()],
      }),
    }
    let wire = encode_lsa(lsa)
    assert_eq(wire.length(), 32)
    let parsed = decode_lsa(wire, DecodeOptions::strict())
    match parsed.body {
      Summary(body) => {
        assert_eq(body.metric, 17)
        assert_eq(body.tos_blocks.length(), 1)
        assert_eq(@bytes.to_hex(body.tos_blocks[0]), "04000009")
      }
      _ => fail("expected summary")
    }
    assert_eq(encode_lsa(parsed), wire)
  }
}

///|
test "mandatory metric has zero TOS and Type 4 has zero mask" {
  for body in ["ffffff0001000011", "ffffff0000000011"] {
    let is_asbr = body == "ffffff0000000011"
    let rejected = try {
      let _ = decode_summary_body(@bytes.from_hex(body).unwrap(), is_asbr)
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
}

///|
test "A.4.5 the first external metric allows only the E bit" {
  let body = @bytes.from_hex("ffffff00810000090000000000000000").unwrap()
  let field = try {
    let _ = decode_as_external_body(body)
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(field, "external.tos")
}

///|
test "checked encoder rejects invalid tags, lengths, field widths and reserved sequence" {
  let network = lsa_from_hex(
    "00010202c0a8aa08c0a8aa088000000137b70020ffffff00c0a8aa03c0a8aa08",
  )
  assert_eq(encode_lsa_checked(network), encode_lsa(network))
  let header = network.header
  let summary : SummaryLsa = {
    network_mask: 0xffffff00L,
    metric: 10,
    tos_blocks: [],
  }
  let invalid_lsas : Array[Lsa] = [
    { ..network, header: { ..header, sequence: 0x80000000L, }, },
    { ..network, header: { ..header, advertising_router: 0x100000000L, }, },
    { ..network, header: { ..header, ls_age: 3601, }, },
    { ..network, body: Summary(summary), },
    { header: { ..header, ls_type: SummaryAsbr, }, body: Summary(summary), },
    {
      header: { ..header, ls_type: SummaryIp, },
      body: Summary({ ..summary, metric: 0x1000000, }),
    },
    {
      header: { ..header, ls_type: SummaryIp, },
      body: Summary({ ..summary, tos_blocks: [Bytes::make(3, 0)], }),
    },
    {
      header: { ..header, ls_type: Other(9), },
      body: Unknown(Bytes::make(65516, 0)),
    },
  ]
  for invalid in invalid_lsas {
    let rejected = try {
      let _ = encode_lsa_checked(invalid)
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
}

///|
test "optional checksum with non-strict length only covers the declared LSA" {
  let bytes = @bytes.from_hex(
    "00010202c0a8aa08c0a8aa088000000137b70020ffffff00c0a8aa03c0a8aa08ffff",
  ).unwrap()
  let decoded = decode_lsa(bytes, {
    strict_length: false,
    verify_checksum: true,
  })
  assert_eq(decoded.header.length, 32)
}
