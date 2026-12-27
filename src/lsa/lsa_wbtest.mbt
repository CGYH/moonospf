///|
fn lsa_from_hex(hex : String) -> Lsa raise @bytes.OspfError {
  let bytes = match @bytes.from_hex(hex) {
    Some(value) => value
    None => raise @bytes.InvalidValue("hex", "malformed test vector")
  }
  decode_lsa(bytes, DecodeOptions::strict())
}

///|
test "decode synthetic network-LSA fields" {
  let lsa = lsa_from_hex(
    "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222",
  )
  assert_eq(lsa.header.ls_age, 457)
  assert_eq(lsa.header.options, 0x22)
  assert_eq(lsa.header.ls_type.code(), 2)
  assert_eq(@bytes.dotted_quad(lsa.header.link_state_id), "198.51.100.33")
  assert_eq(@bytes.dotted_quad(lsa.header.advertising_router), "192.0.2.12")
  assert_eq(lsa.header.sequence, 0x80000011)
  assert_eq(lsa.header.checksum, 0xFD4A)
  assert_eq(lsa.header.length, 36)
  match lsa.body {
    Network(network) => {
      assert_eq(@bytes.dotted_quad(network.network_mask), "255.255.255.224")
      assert_eq(network.attached_routers.length(), 3)
      assert_eq(@bytes.dotted_quad(network.attached_routers[0]), "192.0.2.56")
      assert_eq(@bytes.dotted_quad(network.attached_routers[1]), "192.0.2.12")
      assert_eq(@bytes.dotted_quad(network.attached_routers[2]), "192.0.2.34")
    }
    _ => fail("expected a network-LSA")
  }
}

///|
test "network-LSA re-encodes byte for byte" {
  let hex = "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222"
  let lsa = lsa_from_hex(hex)
  assert_eq(@bytes.to_hex(encode_lsa(lsa)), hex)
}

///|
test "decode synthetic router-LSA and check link kinds" {
  // An ABR/ASBR with a transit network and an unnumbered point-to-point link.
  let hex = "01c92201c000020cc000020c800000119453003403000002c6336421c63364210201001504000020c00002220000006301000008"
  let lsa = lsa_from_hex(hex)
  assert_eq(lsa.header.ls_type.code(), 1)
  assert_eq(lsa.header.checksum, 0x9453)
  assert_eq(@bytes.to_hex(encode_lsa(lsa)), hex)
  match lsa.body {
    Router(router) => {
      // Both B and E are set.
      assert_false(router.v_bit)
      assert_true(router.e_bit)
      assert_true(router.b_bit)
      assert_eq(router.links.length(), 2)
      assert_eq(router.links[0].kind.code(), 2)
      assert_eq(@bytes.dotted_quad(router.links[0].link_id), "198.51.100.33")
      assert_eq(@bytes.dotted_quad(router.links[0].link_data), "198.51.100.33")
      assert_eq(router.links[0].metric, 21)
      assert_eq(@bytes.to_hex(router.links[0].tos_blocks[0]), "04000020")
      assert_eq(router.links[1].kind.code(), 1)
      assert_eq(router.links[1].link_data, 99L)
      assert_eq(router.links[1].metric, 8)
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
      "01c92201c000020cc000020c800000119453003403000002c6336421c63364210201001504000020c00002220000006301000008",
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
    "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222",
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
    "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222ffff",
  ).unwrap()
  let decoded = decode_lsa(bytes, {
    strict_length: false,
    verify_checksum: true,
  })
  assert_eq(decoded.header.length, 36)
}

///|
fn altered_router(
  offset : Int32,
  value : Int32,
) -> Bytes raise @bytes.OspfError {
  let writer = @bytes.ByteWriter::new()
  writer.bytes(
    @bytes.from_hex(
      "01c92201c000020cc000020c800000119453003403000002c6336421c63364210201001504000020c00002220000006301000008",
    ).unwrap(),
  )
  writer.patch_u16(offset, value)
  writer.patch_u16(16, @checksum.compute_lsa_checksum(writer.to_bytes()))
  writer.to_bytes()
}

///|
fn strict_error(wire : Bytes) -> String {
  try {
    let _ = decode_lsa(wire, DecodeOptions::strict())
    ""
  } catch {
    error => error.field_name()
  }
}

///|
test "Router-LSA rejects unrepresentable flags rather than changing bytes on re-encode" {
  for (flag, field) in [(0x0800, "router.flags"), (0x0001, "router.zero")] {
    let wire = altered_router(20, flag)
    assert_true(@checksum.verify_lsa_checksum(wire))
    assert_eq(strict_error(wire), field)
    let diagnostic = decode_lsa(wire, DecodeOptions::lenient())
    assert_eq(diagnostic.header.options, 0x22)
  }
  // A.2 permits unrecognized options. These bits are independent of V/E/B.
  let options = altered_router(2, 0xff01)
  let parsed = decode_lsa(options, DecodeOptions::strict())
  assert_eq(parsed.header.options().encode(), 255)
  assert_eq(encode_lsa_checked(parsed), options)
}

///|
test "Router ID and Network-LSA membership must agree with the advertiser" {
  let wire = altered_router(6, 0x02ff)
  assert_eq(strict_error(wire), "lsa.link_state_id")
  let malformed = decode_lsa(wire, DecodeOptions::lenient())
  let field = try {
    let _ = encode_lsa_checked(malformed)
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(field, "lsa.link_state_id")
  let net = lsa_from_hex(
    "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222",
  )
  let dr = net.header.advertising_router
  for members in [[], [dr], [dr, dr], [1L, 2L]] {
    let bad = {
      ..net,
      body: LsaBody::Network({
        network_mask: 0xffffffe0L,
        attached_routers: members,
      }),
    }
    assert_eq(strict_error(encode_lsa(bad)), "network.attached_routers")
    let error_field = try {
      let _ = encode_lsa_checked(bad)
      ""
    } catch {
      error => error.field_name()
    }
    assert_eq(error_field, "network.attached_routers")
  }
}

///|
test "AS-external and unknown LSAs round trip across both metric types and tag extremes" {
  let network = lsa_from_hex(
    "01c92202c6336421c000020c80000011fd4a0024ffffffe0c0000238c000020cc0000222",
  )
  let extra = @bytes.from_hex("84000002c00002fe11111111").unwrap()
  for e_bit in [true, false] {
    for metric in [0, 1, 0xfffffe, 0xffffff] {
      let lsa : Lsa = {
        header: {
          ..network.header,
          ls_type: AsExternal,
          sequence: 0xffffffffL,
          ls_age: 3600,
        },
        body: AsExternal({
          network_mask: 0xffffff00L,
          e_bit,
          metric,
          forwarding_address: 0xc0000202L,
          external_route_tag: 0xffffffffL,
          tos_blocks: [extra],
        }),
      }
      let wire = encode_lsa_checked(lsa)
      assert_eq(wire.length(), 48)
      assert_eq(wire.at(24).to_int(), if e_bit { 128 } else { 0 })
      assert_eq(@bytes.peek_u16(wire, 26), Some(metric & 0xffff))
      let parsed = decode_lsa(wire, DecodeOptions::strict())
      if parsed.body is AsExternal(body) {
        assert_eq(body.e_bit, e_bit)
        assert_eq(body.metric, metric)
        assert_eq(body.forwarding_address, 0xc0000202L)
        assert_eq(body.external_route_tag, 0xffffffffL)
        assert_eq(body.tos_blocks, [extra])
      } else {
        fail("expected AS-external")
      }
      assert_eq(encode_lsa_checked(parsed), wire)
    }
  }
  for n in [0, 1, 255, 65515] {
    let raw = Bytes::make(n, 0xf1)
    let lsa : Lsa = {
      header: { ..network.header, ls_type: Other(255), },
      body: Unknown(raw),
    }
    let wire = encode_lsa_checked(lsa)
    assert_eq(@bytes.peek_u16(wire, 18), Some(n + 20))
    let parsed = decode_lsa(wire, DecodeOptions::strict())
    assert_eq(parsed.header.ls_type.name(), "other_255")
    if parsed.body is Unknown(body) {
      assert_eq(body, raw)
    } else {
      fail("unknown LSA body lost")
    }
    assert_eq(encode_lsa_checked(parsed), wire)
  }
}

///|
test "all Router-LSA link types and names round trip with 16-bit metric limits" {
  let source = decode_lsa(altered_router(20, 0x0700), DecodeOptions::strict())
  let names = [
    "point_to_point", "transit_network", "stub_network", "virtual_link",
  ]
  for i in 1..<=4 {
    let kind = RouterLinkKind::from_code(i).unwrap()
    assert_eq(router_link_kind_name(kind), names[i - 1])
    let link : RouterLink = {
      kind,
      link_id: 1L,
      link_data: 0xffffffffL,
      metric: 65535,
      tos_blocks: [],
    }
    let lsa : Lsa = {
      ..source,
      body: Router({ v_bit: true, e_bit: true, b_bit: true, links: [link], }),
    }
    let wire = encode_lsa_checked(lsa)
    assert_eq(wire.at(32).to_int(), i)
    let parsed = decode_lsa(wire, DecodeOptions::strict())
    if parsed.body is Router(body) {
      assert_true(body.v_bit && body.e_bit && body.b_bit)
      assert_eq(body.links[0].kind.code(), i)
      assert_eq(body.links[0].metric, 65535)
    } else {
      fail("expected router")
    }
    assert_eq(encode_lsa_checked(parsed), wire)
  }
}

///|
test "LSA decode rejects age, reserved sequence, partial header, trailing body and incomplete TOS blocks" {
  let valid = altered_router(0, 3600)
  for n in 0..<valid.length() {
    assert_true(strict_error(valid[0:n].to_owned()) != "")
  }
  assert_eq(strict_error(valid + Bytes::make(1, 0)), "lsa.length")
  assert_eq(strict_error(altered_router(0, 3601)), "lsa.ls_age")
  assert_eq(strict_error(altered_router(14, 0)), "lsa.sequence")
  assert_eq(strict_error(altered_router(22, 1)), "router.body")
  assert_eq(strict_error(altered_router(32, 0x02ff)), "router.tos_block")
  for
    (typ, hex, expected) in [
      (LsaType::Network, "ffffff0001", "network.attached_routers"),
      (LsaType::SummaryIp, "ffffff000000000105", "summary.tos_block"),
      (
        LsaType::AsExternal,
        "ffffff0000000009000000000000000004",
        "external.tos_block",
      ),
    ] {
    let header = decode_lsa(valid, DecodeOptions::strict()).header
    let wire = encode_lsa({
      header: { ..header, ls_type: typ, },
      body: Unknown(@bytes.from_hex(hex).unwrap()),
    })
    assert_eq(strict_error(wire), expected)
  }
}

///|
test "LSA E-bit diagnostics cover non-stub, stub and unknown capabilities independently" {
  let router = decode_lsa(altered_router(2, 0x0001), DecodeOptions::strict())
  assert_eq(validate_lsa_options(router, false).length(), 1)
  assert_eq(validate_lsa_options(router, true).length(), 0)
  let normal = decode_lsa(altered_router(2, 0x0201), DecodeOptions::strict())
  assert_eq(validate_lsa_options(normal, false).length(), 0)
  assert_eq(validate_lsa_options(normal, true).length(), 1)
  assert_eq(
    validate_lsa_options(
      { ..normal, header: { ..normal.header, options: 256, }, },
      false,
    ),
    ["options does not fit in one octet"],
  )
}

///|
test "zero link cost is reserved for stub links on both checked wire paths" {
  let header = decode_lsa(altered_router(20, 0), DecodeOptions::strict()).header
  for kind in [PointToPoint, TransitNetwork, VirtualLink, StubNetwork] {
    let link : RouterLink = {
      kind,
      link_id: 0xc0000201L,
      link_data: 0xffffffffL,
      metric: 0,
      tos_blocks: [],
    }
    let lsa : Lsa = {
      header,
      body: Router({ v_bit: false, e_bit: false, b_bit: false, links: [link], }),
    }
    let wire = encode_lsa(lsa)
    if kind == StubNetwork {
      assert_eq(
        encode_lsa_checked(decode_lsa(wire, DecodeOptions::strict())),
        wire,
      )
    } else {
      assert_true(@checksum.verify_lsa_checksum(wire))
      assert_eq(strict_error(wire), "router.metric")
      let diagnostic = decode_lsa(wire, DecodeOptions::lenient())
      let field = try {
        let _ = encode_lsa_checked(diagnostic)
        ""
      } catch {
        error => error.field_name()
      }
      assert_eq(field, "router.metric")
    }
  }
}

///|
test "embedded header length validation covers each type without inventing an unknown layout" {
  let base = decode_lsa(altered_router(20, 0), DecodeOptions::strict()).header
  for
    (typ, minimal, invalid) in [
      (LsaType::Router, 24, 32),
      (LsaType::Network, 32, 28),
      (SummaryIp, 28, 30),
      (SummaryAsbr, 28, 24),
      (LsaType::AsExternal, 36, 40),
      (Other(10), 21, 19),
    ] {
    let valid = { ..base, ls_type: typ, length: minimal, }
    validate_wire_header(valid, embedded=true)
    for n in [invalid, 65536] {
      let result = try {
        validate_wire_header({ ..valid, length: n, }, embedded=true)
        ""
      } catch {
        error => error.field_name()
      }
      assert_eq(result, "lsa.length")
    }
  }
  let invalid_alias = { ..base, ls_type: Other(1), }
  let result = try {
    validate_wire_header(invalid_alias, embedded=true)
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(result, "lsa.ls_type")
}

///|
test "all optional arrays respect aggregate LSA length before emission" {
  let source = decode_lsa(altered_router(20, 0), DecodeOptions::strict())
  let h = source.header
  let link : RouterLink = {
    kind: PointToPoint,
    link_id: 2L,
    link_data: 1L,
    metric: 5,
    tos_blocks: [],
  }
  let bad : Array[Lsa] = [
    {
      header: h,
      body: Router({
        v_bit: false,
        e_bit: false,
        b_bit: false,
        links: Array::make(5460, link),
      }),
    },
    {
      header: { ..h, ls_type: Network, },
      body: Network({
        network_mask: 0xffffff00L,
        attached_routers: Array::make(16378, 1L),
      }),
    },
    {
      header: { ..h, ls_type: SummaryIp, },
      body: Summary({
        network_mask: 0xffffff00L,
        metric: 9,
        tos_blocks: Array::make(16377, Bytes::make(4, 0)),
      }),
    },
    {
      header: { ..h, ls_type: AsExternal, },
      body: AsExternal({
        network_mask: 0xffffff00L,
        e_bit: false,
        metric: 9,
        forwarding_address: 0L,
        external_route_tag: 0L,
        tos_blocks: Array::make(5459, Bytes::make(12, 0)),
      }),
    },
  ]
  for item in bad {
    let result = try {
      let _ = encode_lsa_checked(item)
      ""
    } catch {
      error => error.field_name()
    }
    assert_eq(result, "lsa.length")
  }
}
