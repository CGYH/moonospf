///|
fn update_pdu(
  seq : Int64,
  cost : Int32,
  area : Int64,
) -> Bytes raise @bytes.OspfError {
  let header : @packet.PacketHeader = {
    version: 2,
    packet_type: LinkStateUpdate,
    packet_length: 0,
    router_id: 1,
    area_id: area,
    checksum: 0,
    auth_type: 0,
    authentication: Bytes::make(8, 0),
  }
  let lsa : @lsa.Lsa = {
    header: {
      ls_age: 1,
      options: 2,
      ls_type: Router,
      link_state_id: 1,
      advertising_router: 1,
      sequence: seq,
      checksum: 0,
      length: 0,
    },
    body: Router({
      v_bit: false,
      e_bit: false,
      b_bit: true,
      links: [
        {
          link_id: 0xc0000200L,
          link_data: 0xffffff00L,
          kind: StubNetwork,
          metric: cost,
          tos_blocks: [],
        },
      ],
    }),
  }
  @packet.encode_packet(LinkStateUpdate(header, { lsa_count: 1, lsas: [lsa], }))
}

///|
test "strict LSU replay preserves per-area identity and handles stale copies" {
  let old = update_pdu(0x80000001L, 40, 0)
  let fresh = update_pdu(0x80000002L, 5, 0)
  let other = update_pdu(0x80000001L, 5, 1)
  let result = replay([old, fresh, old, fresh, other], 1, false, fn(_, _) { 7L })
  assert_eq(result.packet_count, 5)
  assert_eq(result.update_count, 5)
  assert_eq(result.installed, 2)
  assert_eq(result.replaced, 1)
  assert_eq(result.duplicates, 1)
  assert_eq(result.older, 1)
  assert_eq(result.table.routes.length(), 1)
  // Both databases retain their own Router-LSA. Only the selected
  // associated area contributes to this network route (§11, §16.8).
  assert_eq(result.table.areas.length(), 2)
  let zero = result.table.areas[0]
  let one = result.table.areas[1]
  assert_eq(zero.area_id, 0L)
  assert_eq(one.area_id, 1L)
  assert_eq(zero.db.lookup(1, 1, 1).unwrap().header.sequence, 0x80000002L)
  assert_eq(one.db.lookup(1, 1, 1).unwrap().header.sequence, 0x80000001L)
  let route = result.table.routes[0]
  assert_eq(route.cost, 5)
  assert_eq(route.area_id, 0L)
  assert_eq(route.equal_paths.length(), 1)
  assert_eq(route.equal_paths[0].area_id, 0L)
  assert_eq(route.equal_paths[0].next_hop.interface, 7L)
}

///|
test "capture accepts both JSON forms and refuses a damaged PDU with its index" {
  let wire = update_pdu(0x80000001L, 40, 0)
  let hex = @bytes.to_hex(wire)
  let packets = parse_capture(
    "[\"" + hex + "\",{\"input\":{\"value\":\"" + hex + "\"}}]",
  )
  assert_eq(packets[0], wire)
  assert_eq(packets[1], wire)
  packets.push(Bytes::make(3, 0))
  let field = try {
    let _ = replay(packets, 1, false, fn(_, _) { 0L })
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(field, "packets[2].packet.header")
}

///|
test "replay reports invalid input, absent roots and missing updates" {
  for bad in ["[", "{}", "[42]", "[\"xx\"]"] {
    let rejected = try {
      let _ = parse_capture(bad)
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
  let wire = update_pdu(0x80000001L, 40, 0)
  for packets in [[], [wire]] {
    let rejected = try {
      let _ = replay(packets, 2, false, fn(_, _) { 0L })
      false
    } catch {
      _ => true
    }
    assert_true(rejected)
  }
}

///|
test "packet JSON rejects shadowed keys and non-hex encodings" {
  let duplicate =
    #|[{"input":{"value":"01","value":"02"}}]
  let encoding =
    #|["00",{"input":{"encoding":"base64","value":"02"}}]
  for
    (text, expected) in [
      (duplicate, "packets"),
      (encoding, "packets[1].input.encoding"),
    ] {
    let field = try {
      let _ = parse_capture(text)
      ""
    } catch {
      error => error.field_name()
    }
    assert_eq(field, expected)
  }
}

///|
test "even non-update PDUs must use Null authentication" {
  let hello = @bytes.from_hex(
    "02010030c000020c000000000000000200000910000013ecffffff0000050250000000140a46000c0a46000bc000020b",
  ).unwrap()
  let valid = update_pdu(0x80000001L, 40, 0)
  let field = try {
    let _ = replay([valid, hello], 1, false, fn(_, _) { 0L })
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(field, "packets[1].auth_type")
}

///|
fn type5_packet(area : Int64, age : Int32) -> Bytes raise @bytes.OspfError {
  let header : @packet.PacketHeader = {
    version: 2,
    packet_type: LinkStateUpdate,
    packet_length: 0,
    router_id: 2,
    area_id: area,
    checksum: 0,
    auth_type: 0,
    authentication: Bytes::make(8, 0),
  }
  let lsa : @lsa.Lsa = {
    header: {
      ls_age: age,
      options: 2,
      ls_type: AsExternal,
      link_state_id: 0xcb007100L,
      advertising_router: 3,
      sequence: 0x80000001L,
      checksum: 0,
      length: 0,
    },
    body: AsExternal({
      network_mask: 0xffffff00L,
      e_bit: true,
      metric: 5,
      forwarding_address: 0,
      external_route_tag: 8,
      tos_blocks: [],
    }),
  }
  @packet.encode_packet(LinkStateUpdate(header, { lsa_count: 1, lsas: [lsa], }))
}

///|
test "a Type 5 withdrawal in one area suppresses older copies in every area" {
  let a = update_pdu(0x80000001L, 7, 0)
  let b = update_pdu(0x80000001L, 8, 1)
  let first = type5_packet(0, 12)
  let copy = type5_packet(1, 13)
  let flushed = type5_packet(1, 3600)
  let result = replay([a, b, first, copy, flushed, first], 1, false, fn(_, _) {
    0L
  })
  assert_eq(result.installed, 3)
  assert_eq(result.replaced, 1)
  assert_eq(result.older, 1)
  assert_eq(result.duplicates, 1)
  assert_eq(result.table.areas.length(), 2)
  for area in result.table.areas {
    assert_eq(area.externals.length(), 1)
    assert_eq(area.externals[0].header.ls_age, 3600)
    assert_true(area.db.lookup(5, 0xcb007100L, 3) is None)
  }
  assert_eq(result.table.routes.length(), 1)
  assert_eq(result.table.routes[0].cost, 7)
}

///|
test "replay selects one area for an internal network independently of capture order" {
  let backbone = update_pdu(0x80000002L, 5, 0)
  for (cost, expected_area) in [(5, 0L), (3, 1L)] {
    let non_backbone = update_pdu(0x80000001L, cost, 1)
    for packets in [[backbone, non_backbone], [non_backbone, backbone]] {
      let result = replay(packets, 1, false, fn(_, _) { 7L })
      assert_eq(result.installed, 2)
      assert_eq(result.table.routes.length(), 1)
      let route = result.table.routes[0]
      assert_eq(route.cost, cost)
      assert_eq(route.area_id, expected_area)
      assert_eq(route.equal_paths.length(), 1)
      assert_eq(route.equal_paths[0].area_id, expected_area)
      assert_eq(route.equal_paths[0].next_hop.interface, 7L)
    }
  }
}

///|
test "a valid packet carrying an unknown LSA round-trips but cannot enter replay" {
  // A four-octet uninterpreted body with its own LSA and packet checksums.
  let unknown_wire = @bytes.from_hex(
    "02040034c000020b00000000c828000000000000000000000000000100060209c0000263c000020b8000000168f4001801020304",
  ).unwrap()
  let decoded = @packet.decode_packet(
    unknown_wire,
    @lsa.DecodeOptions::strict(),
  )
  assert_eq(@packet.encode_packet(decoded), unknown_wire)
  let valid = update_pdu(0x80000001L, 7, 0)
  let field = try {
    let _ = replay([valid, unknown_wire], 1, false, fn(_, _) { 0L })
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(field, "packets[1].lsa.ls_type")
}
