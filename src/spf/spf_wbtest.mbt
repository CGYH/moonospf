///|
fn router_lsa(id : Int64, flags : @lsa.RouterLsa, db : @lsdb.Lsdb) -> Unit {
  let _ = db.insert({
    header: @lsa.LsaHeader::{
      ls_age: 1,
      options: 2,
      ls_type: @lsa.LsaType::Router,
      link_state_id: id,
      advertising_router: id,
      sequence: 0x80000001L,
      checksum: 0,
      length: 20,
    },
    body: @lsa.LsaBody::Router(flags),
  })
}

///|
fn network_lsa(
  lsid : Int64,
  adv : Int64,
  mask : Int64,
  attached : Array[Int64],
  db : @lsdb.Lsdb,
) -> Unit {
  let _ = db.insert({
    header: @lsa.LsaHeader::{
      ls_age: 1,
      options: 2,
      ls_type: @lsa.LsaType::Network,
      link_state_id: lsid,
      advertising_router: adv,
      sequence: 0x80000001L,
      checksum: 0,
      length: 20,
    },
    body: @lsa.LsaBody::Network({
      network_mask: mask,
      attached_routers: attached,
    }),
  })
}

///|
fn link(
  kind : @lsa.RouterLinkKind,
  link_id : Int64,
  link_data : Int64,
  metric : Int32,
) -> @lsa.RouterLink {
  { link_id, link_data, kind, metric, tos_blocks: [], }
}

///|
fn no_interface(_root : Int64, _peer : Int64) -> Int64 {
  0
}

///|
test "single router with one stub yields the stub route" {
  let db = @lsdb.Lsdb::new()
  router_lsa(
    0x01010101,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::StubNetwork, 0x0A000000, 0xFFFFFF00L, 1),
      ],
    },
    db,
  )
  let result = compute_spf(db, 0x01010101, no_interface) catch {
    _ => abort("spf failed")
  }
  assert_eq(result.routes.length(), 1)
  assert_eq(@bytes.dotted_quad(result.routes[0].destination_id), "10.0.0.0")
  assert_eq(result.routes[0].cost, 1)
}

///|
test "point-to-point pair: root reaches the peer at the link metric" {
  let db = @lsdb.Lsdb::new()
  router_lsa(
    0x01010101,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x02020202, 0x0A000001, 10),
      ],
    },
    db,
  )
  // The peer is an AS boundary router so it earns a routing table entry.
  router_lsa(
    0x02020202,
    {
      v_bit: false,
      e_bit: true,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x01010101, 0x0A000002, 10),
      ],
    },
    db,
  )
  let result = compute_spf(db, 0x01010101, no_interface) catch {
    _ => abort("spf failed")
  }
  assert_eq(result.vertices.length(), 2)
  assert_eq(result.routes.length(), 1)
  assert_eq(result.routes[0].destination_kind.name(), "router")
  assert_eq(@bytes.dotted_quad(result.routes[0].destination_id), "2.2.2.2")
  assert_eq(result.routes[0].cost, 10)
  assert_eq(result.routes[0].next_hops.length(), 1)
  assert_eq(
    @bytes.dotted_quad(result.routes[0].next_hops[0].interface),
    "10.0.0.1",
  )
}

///|
test "one-way link is dropped because the peer never points back" {
  let db = @lsdb.Lsdb::new()
  router_lsa(
    0x01010101,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x02020202, 0x0A000001, 10),
      ],
    },
    db,
  )
  router_lsa(
    0x02020202,
    { v_bit: false, e_bit: true, b_bit: false, links: [], },
    db,
  )
  let result = compute_spf(db, 0x01010101, no_interface) catch {
    _ => abort("spf failed")
  }
  assert_eq(result.vertices.length(), 1)
  assert_eq(result.routes.length(), 0)
}

///|
test "broadcast network connects three routers at zero transit cost" {
  let db = @lsdb.Lsdb::new()
  let net = 0xC000020BL // 192.0.2.11, the DR interface
  router_lsa(
    0x01010101,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [link(@lsa.RouterLinkKind::TransitNetwork, net, 0xC000020BL, 10)],
    },
    db,
  )
  router_lsa(
    0x02020202,
    {
      v_bit: false,
      e_bit: true,
      b_bit: false,
      links: [link(@lsa.RouterLinkKind::TransitNetwork, net, 0xC0000216L, 10)],
    },
    db,
  )
  router_lsa(
    0x03030303,
    {
      v_bit: false,
      e_bit: true,
      b_bit: false,
      links: [link(@lsa.RouterLinkKind::TransitNetwork, net, 0xC0000221L, 10)],
    },
    db,
  )
  network_lsa(
    net,
    0x01010101,
    0xFFFFFF00L,
    [0x01010101, 0x02020202, 0x03030303],
    db,
  )
  let result = compute_spf(db, 0x01010101, no_interface) catch {
    _ => abort("spf failed")
  }
  // Root + two peer routers + one network vertex.
  assert_eq(result.vertices.length(), 4)
  assert_eq(result.routes.length(), 3)
  for route in result.routes {
    assert_eq(route.cost, 10)
    if route.destination_kind == RouteNetwork {
      assert_eq(@bytes.dotted_quad(route.destination_id), "192.0.2.0")
      assert_eq(route.next_hops[0].next_router, 0L)
    } else {
      let expected = if route.destination_id == 0x02020202L {
        lid("192.0.2.22")
      } else {
        lid("192.0.2.33")
      }
      assert_eq(route.next_hops[0].interface, lid("192.0.2.11"))
      assert_eq(route.next_hops[0].next_router, expected)
    }
  }
}

///|
test "stub network cost adds the parent distance" {
  let db = @lsdb.Lsdb::new()
  router_lsa(
    0x01010101,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x02020202, 0x0A000001, 10),
      ],
    },
    db,
  )
  router_lsa(
    0x02020202,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x01010101, 0x0A000002, 10),
        link(@lsa.RouterLinkKind::StubNetwork, 0x0B000000, 0xFFFFFF00L, 5),
      ],
    },
    db,
  )
  let result = compute_spf(db, 0x01010101, no_interface) catch {
    _ => abort("spf failed")
  }
  assert_eq(result.routes.length(), 1)
  assert_eq(@bytes.dotted_quad(result.routes[0].destination_id), "11.0.0.0")
  assert_eq(result.routes[0].cost, 15)
}

///|
test "root not present in the database is a stable error" {
  let db = @lsdb.Lsdb::new()
  let outcome = try {
    let _ = compute_spf(db, 0x01010101, no_interface)
    "no_error"
  } catch {
    @bytes.OspfError::InvalidValue(field, _) => field
    _ => "other"
  }
  assert_eq(outcome, "spf.root")
}

///|
test "four-node case: two routers, one transit network, one stub" {
  // Topology (derived per RFC 2328 16.1, not an RFC example):
  //   R1 ----(p2p, cost 10)---- R2 ----(broadcast 10.0.1.0/24, R2 is DR)
  //                                     |
  //                                   cost 5 stub 10.0.2.0/24 on R2
  // R3 is attached to the same broadcast network.
  let db = @lsdb.Lsdb::new()
  let net : Int64 = 0x0A000101L // 10.0.1.1, the DR interface
  router_lsa(
    0x01010101L,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x02020202L, 0x0A000001L, 10),
      ],
    },
    db,
  )
  router_lsa(
    0x02020202L,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x01010101L, 0x0A000002L, 10),
        link(@lsa.RouterLinkKind::TransitNetwork, net, 0x0A000101L, 20),
        link(@lsa.RouterLinkKind::StubNetwork, 0x0A000200L, 0xFFFFFF00L, 5),
      ],
    },
    db,
  )
  router_lsa(
    0x03030303L,
    {
      v_bit: false,
      e_bit: true,
      b_bit: false,
      links: [link(@lsa.RouterLinkKind::TransitNetwork, net, 0x0A000103L, 20)],
    },
    db,
  )
  network_lsa(net, 0x02020202L, 0xFFFFFF00L, [0x02020202L, 0x03030303L], db)
  let result = compute_spf(db, 0x01010101L, no_interface) catch {
    _ => abort("spf failed")
  }
  // Root 0, R2 10, transit network 30 (R2 10 + link 20), R3 30, stub 15
  // (R2 10 + stub link 5). The stub is reachable through R2, not through the
  // transit network, so its cost is 15.
  assert_eq(result.vertices.length(), 4)
  // R3 router, the 10.0.1.0/24 transit network, and the R2 stub network.
  assert_eq(result.routes.length(), 3)
  let mut router_cost = 0
  let mut transit_cost = 0
  let mut stub_cost = 0
  for route in result.routes {
    if route.destination_kind.name() == "router" {
      router_cost = route.cost
      assert_eq(@bytes.dotted_quad(route.destination_id), "3.3.3.3")
    } else if @bytes.dotted_quad(route.destination_id) == "10.0.1.0" {
      transit_cost = route.cost
    } else {
      stub_cost = route.cost
      assert_eq(@bytes.dotted_quad(route.destination_id), "10.0.2.0")
    }
  }
  assert_eq(router_cost, 30)
  assert_eq(transit_cost, 30)
  assert_eq(stub_cost, 15)
}

///|
test "equal-cost paths merge their next hops" {
  // Two parallel point-to-point links between R1 and R2, same cost.
  let db = @lsdb.Lsdb::new()
  router_lsa(
    0x01010101L,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x02020202L, 0x0A000001L, 10),
        link(@lsa.RouterLinkKind::PointToPoint, 0x02020202L, 0x0A000011L, 10),
      ],
    },
    db,
  )
  router_lsa(
    0x02020202L,
    {
      v_bit: false,
      e_bit: true,
      b_bit: false,
      links: [
        link(@lsa.RouterLinkKind::PointToPoint, 0x01010101L, 0x0A000002L, 10),
      ],
    },
    db,
  )
  let result = compute_spf(db, 0x01010101L, no_interface) catch {
    _ => abort("spf failed")
  }
  assert_eq(result.routes.length(), 1)
  assert_eq(result.routes[0].cost, 10)
  // The two interfaces and the advertising router are retained in each path.
  assert_eq(result.routes[0].next_hops.length(), 2)
  assert_eq(result.routes[0].paths().length(), 2)
  assert_eq(result.routes[0].paths()[0].advertising_router, 0x02020202L)
  assert_eq(
    @bytes.dotted_quad(result.routes[0].paths()[0].next_hop.interface),
    "10.0.0.1",
  )
  assert_eq(
    @bytes.dotted_quad(result.routes[0].paths()[1].next_hop.interface),
    "10.0.0.17",
  )
}

///|
test "network vertex is preferred over router vertex on a tie" {
  // R1 is root. Its transit network and a directly connected router both sit at
  // distance 10; per 16.1 the network must be expanded first. The observable
  // consequence for this profile is that the network vertex appears before the
  // router vertex in the sorted vertex list.
  let db = @lsdb.Lsdb::new()
  let net : Int64 = 0x0A000101L
  router_lsa(
    0x01010101L,
    {
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [link(@lsa.RouterLinkKind::TransitNetwork, net, 0x0A000101L, 10)],
    },
    db,
  )
  router_lsa(
    0x02020202L,
    {
      v_bit: false,
      e_bit: true,
      b_bit: false,
      links: [link(@lsa.RouterLinkKind::TransitNetwork, net, 0x0A000102L, 10)],
    },
    db,
  )
  network_lsa(net, 0x01010101L, 0xFFFFFF00L, [0x01010101L, 0x02020202L], db)
  let result = compute_spf(db, 0x01010101L, no_interface) catch {
    _ => abort("spf failed")
  }
  // The root router is reported first; among the distance-10 vertices the
  // network sorts before the peer router.
  assert_eq(result.vertices[0].kind.name(), "router")
  assert_eq(result.vertices[0].distance, 0)
  assert_eq(result.vertices[1].kind.name(), "network")
  assert_eq(result.vertices[1].distance, 10)
  assert_eq(result.vertices[2].kind.name(), "router")
  assert_eq(result.vertices[2].distance, 10)
}

///|
test "unequal parallel links only contribute minimum-cost interfaces" {
  let (_, db) = small_area("1.1.1.1", "2.2.2.2", false)
  let _ = db.insert(
    rlsa("1.1.1.1", false, false, [
      rlink(PointToPoint, "2.2.2.2", "10.0.1.1", 99),
      rlink(PointToPoint, "2.2.2.2", "10.0.0.1", 10),
    ]),
  )
  let result = compute_spf(db, lid("1.1.1.1"), no_interface)
  assert_eq(result.routes[0].cost, 10)
  assert_eq(result.routes[0].next_hops.length(), 1)
  assert_eq(result.routes[0].next_hops[0].interface, lid("10.0.0.1"))
}

///|
test "stub prefixes retain their masks and resolve local interfaces via callback" {
  let db = @lsdb.Lsdb::new()
  let _ = db.insert(
    rlsa("1.1.1.1", false, false, [
      rlink(StubNetwork, "10.0.0.0", "255.255.0.0", 4),
      rlink(StubNetwork, "10.0.0.0", "255.255.255.0", 9),
    ]),
  )
  let result = compute_spf(db, lid("1.1.1.1"), fn(_, _) { lid("10.0.0.1") })
  assert_eq(result.routes.length(), 2)
  assert_eq(result.routes[0].mask, lid("255.255.255.0"))
  assert_eq(result.routes[1].mask, lid("255.255.0.0"))
  assert_eq(result.routes[1].next_hops[0].interface, lid("10.0.0.1"))
}

///|
test "network ID may equal a router ID and the Network-LSA advertiser is the DR" {
  let db = @lsdb.Lsdb::new()
  let root = lid("1.1.1.1")
  let network = lid("10.0.1.2")
  let _ = db.insert(
    rlsa("1.1.1.1", false, false, [
      rlink(TransitNetwork, "10.0.1.2", "10.0.1.1", 6),
      rlink(StubNetwork, "10.0.1.0", "255.255.255.0", 20),
    ]),
  )
  let _ = db.insert(
    rlsa("10.0.1.2", true, false, [
      rlink(TransitNetwork, "10.0.1.2", "10.0.1.3", 6),
    ]),
  )
  let _ = db.insert(
    rlsa("3.3.3.3", false, false, [
      rlink(TransitNetwork, "10.0.1.2", "10.0.1.2", 6),
    ]),
  )
  network_lsa(
    network,
    lid("3.3.3.3"),
    0xffffff00L,
    [root, network, lid("3.3.3.3")],
    db,
  )
  let result = compute_spf(db, root, no_interface)
  assert_eq(result.vertices.length(), 4)
  assert_eq(result.routes.length(), 2)
  assert_eq(result.routes[0].next_hops[0].next_router, lid("10.0.1.3"))
  assert_eq(result.routes[1].paths()[0].advertising_router, lid("3.3.3.3"))
  assert_eq(result.routes[1].cost, 6)
}

///|
test "equal stub costs behind one next hop retain both advertisers" {
  let db = @lsdb.Lsdb::new()
  let _ = db.insert(
    rlsa("1.1.1.1", false, false, [
      rlink(PointToPoint, "2.2.2.2", "10.0.0.1", 1),
    ]),
  )
  let _ = db.insert(
    rlsa("2.2.2.2", false, false, [
      rlink(PointToPoint, "1.1.1.1", "10.0.0.2", 1),
      rlink(PointToPoint, "3.3.3.3", "10.0.1.1", 1),
      rlink(StubNetwork, "192.0.2.0", "255.255.255.0", 2),
    ]),
  )
  let _ = db.insert(
    rlsa("3.3.3.3", false, false, [
      rlink(PointToPoint, "2.2.2.2", "10.0.1.2", 1),
      rlink(StubNetwork, "192.0.2.0", "255.255.255.0", 1),
    ]),
  )
  let result = compute_spf(db, lid("1.1.1.1"), no_interface)
  assert_eq(result.routes.length(), 1)
  let route = result.routes[0]
  assert_eq(route.next_hops.length(), 1)
  assert_eq(route.paths().length(), 2)
  assert_eq(route.paths()[1].advertising_router, lid("3.3.3.3"))
  assert_eq(route.advertising_router(), lid("3.3.3.3"))
}
