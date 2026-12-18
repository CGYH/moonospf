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
  let route = result.table.routes[0]
  assert_eq(route.cost, 5)
  assert_eq(route.equal_paths.length(), 2)
  assert_eq(route.equal_paths[1].area_id, 1L)
  assert_eq(route.equal_paths[1].next_hop.interface, 7L)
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
