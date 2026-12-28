///|
test "16.4 projecting distinct internal advertisers onto an ASBR cannot duplicate a path" {
  let a = peer_area(0, "2.2.2.2", 4, false)
  let _ = a.db.insert(
    rlsa("2.2.2.2", true, true, [
      rlink(PointToPoint, "1.1.1.1", "10.0.0.2", 15),
      rlink(PointToPoint, "3.3.3.3", "10.0.1.2", 2),
      rlink(StubNetwork, "192.0.2.0", "255.255.255.0", 5),
    ]),
  )
  let _ = a.db.insert(
    rlsa("3.3.3.3", false, false, [
      rlink(PointToPoint, "2.2.2.2", "10.0.1.3", 7),
      rlink(StubNetwork, "192.0.2.0", "255.255.255.0", 3),
    ]),
  )
  a.externals.push(
    external_lsa(
      "198.51.100.0", "2.2.2.2", "255.255.255.0", 7, false, "192.0.2.10", 1,
    ),
  )
  let table = RouteTable::compute([a], lid("1.1.1.1"), false, no_interface)
  let fa = table
    .lookup(RouteNetwork, lid("192.0.2.0"), lid("255.255.255.0"))
    .unwrap()
  assert_eq(fa.equal_paths.length(), 2)
  let ext = chosen_external(table)
  assert_eq(ext.cost, 16)
  assert_eq(ext.equal_paths.length(), 1)
  assert_eq(ext.equal_paths[0].advertising_router, lid("2.2.2.2"))
  assert_eq(ext.equal_paths[0].next_hop.next_router, 0L)
}

///|
test "16.5 transit cost increases compare the backbone ASBR even with a cheaper non-backbone route" {
  let a = peer_area(0, "2.2.2.2", 10, false)
  let b = peer_area(5, "3.3.3.3", 2, true)
  let c = peer_area(7, "4.4.4.4", 1, false)
  let _ = a.db.insert(summary_lsa(4, "4.4.4.4", "2.2.2.2", "0.0.0.0", 20, 1))
  let _ = b.db.insert(summary_lsa(4, "4.4.4.4", "3.3.3.3", "0.0.0.0", 2, 1))
  a.externals.push(external_from("4.4.4.4", 10, false))
  let table = RouteTable::compute(
    [b, c, a],
    lid("1.1.1.1"),
    false,
    no_interface,
  )
  assert_eq(table.lookup(RouteRouter, lid("4.4.4.4"), 0).unwrap().cost, 4)
  let changed = summary_lsa(4, "4.4.4.4", "3.3.3.3", "0.0.0.0", 5, 1)
  let _ = b.db.insert(changed)
  table.incremental_summary(changed, 5)
  assert_eq(table.incremental_action, "transit_full_recompute")
  assert_eq(table.dijkstra_runs, 6)
  assert_eq(table.lookup(RouteRouter, lid("4.4.4.4"), 0).unwrap().cost, 7)
  assert_eq(chosen_external(table).cost, 11)
  let full = RouteTable::compute([a, b, c], table.root, false, no_interface)
  assert_true(table.routes == full.routes)
}

///|
test "16.5 an external-only destination cannot trigger a transit cost increase" {
  let a = peer_area(0, "2.2.2.2", 10, false)
  let b = peer_area(5, "3.3.3.3", 2, true)
  a.externals.push(external_from("2.2.2.2", 10, false))
  let table = RouteTable::compute([a, b], lid("1.1.1.1"), false, no_interface)
  let changed = summary_lsa(3, "198.51.100.0", "3.3.3.3", "255.255.255.0", 5, 1)
  let _ = b.db.insert(changed)
  table.incremental_summary(changed, 5)
  assert_eq(table.dijkstra_runs, 2)
  assert_eq(chosen_external(table).cost, 20)
  let full = RouteTable::compute([b, a], table.root, false, no_interface)
  assert_true(table.routes == full.routes)
}

///|
test "11.1 an active range blocks forwarding through a less specific route across a hole" {
  let a = peer_area(0, "2.2.2.2", 4, false)
  let b = peer_area(7, "3.3.3.3", 2, false)
  let _ = b.db.insert(
    rlsa("3.3.3.3", true, false, [
      rlink(PointToPoint, "1.1.1.1", "10.0.0.2", 2),
      rlink(StubNetwork, "192.0.1.0", "255.255.255.0", 5),
    ]),
  )
  b.ranges.push({
    prefix: lid("192.0.0.0"),
    mask: lid("255.255.0.0"),
    active: true,
  })
  let _ = a.db.insert(summary_lsa(3, "0.0.0.0", "2.2.2.2", "0.0.0.0", 1, 1))
  a.externals.push(
    external_lsa(
      "198.51.100.0", "2.2.2.2", "255.255.255.0", 7, false, "192.0.2.10", 1,
    ),
  )
  let table = RouteTable::compute([a, b], lid("1.1.1.1"), false, no_interface)
  for age in [3600, 1, 3600] {
    let changed = summary_lsa(
      3, "192.0.2.0", "2.2.2.2", "255.255.255.0", 6, age,
    )
    let _ = a.db.insert(changed)
    table.incremental_summary(changed, 0)
    if age == 3600 {
      assert_true(
        table.lookup(RouteNetwork, lid("198.51.100.0"), lid("255.255.255.0"))
        is None,
      )
    } else {
      assert_eq(chosen_external(table).cost, 17)
    }
    let full = RouteTable::compute([b, a], table.root, false, no_interface)
    assert_true(table.routes == full.routes)
  }
}

///|
test "16.4 a forwarding address on the directly attached broadcast LAN is the next router" {
  let a = peer_area(0, "2.2.2.2", 4, false)
  let _ = a.db.insert(
    rlsa("1.1.1.1", true, false, [
      rlink(PointToPoint, "2.2.2.2", "10.0.0.1", 4),
      rlink(TransitNetwork, "192.0.2.3", "192.0.2.1", 8),
    ]),
  )
  let _ = a.db.insert(
    rlsa("3.3.3.3", false, false, [
      rlink(TransitNetwork, "192.0.2.3", "192.0.2.3", 2),
    ]),
  )
  network_lsa(
    lid("192.0.2.3"),
    lid("3.3.3.3"),
    lid("255.255.255.0"),
    [lid("1.1.1.1"), lid("3.3.3.3")],
    a.db,
  )
  a.externals.push(
    external_lsa(
      "198.51.100.0", "2.2.2.2", "255.255.255.0", 7, false, "192.0.2.42", 1,
    ),
  )
  let table = RouteTable::compute([a], lid("1.1.1.1"), true, no_interface)
  let ext = chosen_external(table)
  assert_eq(ext.cost, 15)
  assert_eq(ext.equal_paths[0].next_hop.interface, lid("192.0.2.1"))
  assert_eq(ext.equal_paths[0].next_hop.next_router, lid("192.0.2.42"))
  let direct = table
    .lookup(RouteNetwork, lid("192.0.2.0"), lid("255.255.255.0"))
    .unwrap()
  assert_eq(direct.equal_paths[0].next_hop.next_router, 0L)
}

///|
test "16.1 the network ID must unambiguously name one usable LSA" {
  let db = @lsdb.Lsdb::new()
  let _ = db.insert(
    rlsa("1.1.1.1", false, false, [
      rlink(TransitNetwork, "192.0.2.3", "192.0.2.1", 6),
    ]),
  )
  let net = lid("192.0.2.3")
  let root = lid("1.1.1.1")
  network_lsa(net, lid("2.2.2.2"), lid("255.255.0.0"), [root], db)
  network_lsa(net, lid("3.3.3.3"), lid("255.255.255.0"), [root], db)
  let invalid = try {
    let _ = compute_spf(db, root, no_interface)
    ""
  } catch {
    err => err.field_name()
  }
  assert_eq(invalid, "spf.network_id")
  let old = db.lookup(2, net, lid("2.2.2.2")).unwrap()
  let _ = db.insert({ ..old, header: { ..old.header, ls_age: 3600, }, })
  let result = compute_spf(db, root, no_interface)
  assert_eq(result.routes[0].mask, lid("255.255.255.0"))
}

///|
test "16.1 zero transit cost and out-of-width metrics cannot enter Dijkstra" {
  for cost in [0, -1, 65536] {
    let area = peer_area(0, "2.2.2.2", cost, false)
    let invalid = try {
      let _ = compute_spf(area.db, lid("1.1.1.1"), no_interface)
      ""
    } catch {
      err => err.field_name()
    }
    assert_eq(invalid, "spf.metric")
  }
}

///|
test "16.1 network tie propagates both the broadcast peer and the parallel point-to-point path" {
  let db = @lsdb.Lsdb::new()
  let root = lid("1.1.1.1")
  let net = lid("192.0.2.12")
  let peer = lid("2.2.2.2")
  let _ = db.insert(
    rlsa("1.1.1.1", false, false, [
      rlink(PointToPoint, "2.2.2.2", "203.0.113.1", 8),
      rlink(TransitNetwork, "192.0.2.12", "0.0.0.0", 8),
      rlink(PointToPoint, "4.4.4.4", "10.0.0.1", 1),
      rlink(VirtualLink, "3.3.3.3", "10.0.0.2", 1),
    ]),
  )
  let _ = db.insert(
    rlsa("2.2.2.2", false, true, [
      rlink(TransitNetwork, "192.0.2.12", "192.0.2.12", 50),
      rlink(PointToPoint, "1.1.1.1", "203.0.113.2", 600),
      rlink(StubNetwork, "10.0.0.4", "255.255.255.255", 0),
    ]),
  )
  // One attached router does not point back and a second is absent.
  let _ = db.insert(rlsa("3.3.3.3", true, true, []))
  network_lsa(
    net,
    peer,
    lid("255.255.255.0"),
    [peer, lid("3.3.3.3"), root, lid("4.4.4.4")],
    db,
  )
  let spf = compute_spf(db, root, fn(_, _) { lid("192.0.2.11") })
  assert_eq(spf.vertices.length(), 3)
  assert_true(spf.vertices[1].kind == NetworkVertex)
  let host = spf.routes[1]
  assert_eq(host.destination_id, lid("10.0.0.4"))
  assert_eq(host.cost, 8)
  assert_eq(host.next_hops.length(), 2)
  assert_eq(host.next_hops[0].interface, lid("192.0.2.11"))
  assert_eq(host.next_hops[0].next_router, net)
  assert_eq(host.next_hops[1].interface, lid("203.0.113.1"))
  assert_eq(host.next_hops[1].next_router, 0L)
}

///|
test "16.1 old and new DR tie keeps the higher LSID and merges an equal stub" {
  let root = lid("1.1.1.1")
  for reverse in [true, false] {
    let db = @lsdb.Lsdb::new()
    let links = [
      rlink(TransitNetwork, "192.0.2.101", "10.0.0.8", 8),
      rlink(TransitNetwork, "192.0.2.21", "10.0.0.7", 8),
      rlink(StubNetwork, "192.0.2.0", "255.255.255.0", 8),
      rlink(StubNetwork, "10.1.0.0", "255.255.0.0", 15),
      rlink(StubNetwork, "10.1.0.0", "255.255.0.0", 2),
    ]
    if reverse {
      links.rev_in_place()
    }
    let _ = db.insert(rlsa("1.1.1.1", false, false, links))
    network_lsa(
      lid("192.0.2.21"),
      lid("2.2.2.2"),
      lid("255.255.255.0"),
      [root],
      db,
    )
    network_lsa(
      lid("192.0.2.101"),
      lid("3.3.3.3"),
      lid("255.255.255.0"),
      [root],
      db,
    )
    let result = compute_spf(db, root, fn(_, _) { lid("10.0.0.5") })
    assert_eq(result.routes.length(), 2)
    assert_eq(result.routes[0].cost, 2)
    let shared = result.routes[1]
    assert_eq(shared.advertising_router(), lid("3.3.3.3"))
    assert_eq(shared.equal_paths.length(), 2)
    assert_eq(shared.equal_paths[0].next_hop.interface, lid("10.0.0.5"))
    assert_eq(shared.equal_paths[1].next_hop.interface, lid("10.0.0.8"))
  }
}

///|
test "16.1 malformed root body and invalid IPv4 masks produce field-specific errors" {
  let bad = rlsa("1.1.1.1", false, false, [
    rlink(StubNetwork, "10.0.0.0", "255.0.255.0", 1),
  ])
  let db = @lsdb.Lsdb::new()
  for expected in ["spf.root", "spf.stub_mask", "spf.network_mask"] {
    if expected == "spf.root" {
      let _ = db.insert({ ..bad, body: Unknown(b""), })
    } else if expected == "spf.stub_mask" {
      let _ = db.insert(bad)
    } else {
      network_lsa(3, 3, 0x100000000L, [3L], db)
    }
    let field = try {
      let _ = compute_spf(db, lid("1.1.1.1"), no_interface)
      ""
    } catch {
      err => err.field_name()
    }
    assert_eq(field, expected)
  }
}

///|
test "boundaries: advertised infinity is unreachable but finite metrics may sum above it" {
  assert_true(path_cost(0x7fffffff - 65535, 65535) == Some(0x7fffffff))
  assert_true(path_cost(0x7fffffff - 65534, 65535) is None)
  let a = peer_area(0, "2.2.2.2", 65535, false)
  let _ = a.db.insert(
    summary_lsa(3, "192.0.2.0", "2.2.2.2", "255.255.255.0", 0xfffffe, 1),
  )
  let _ = a.db.insert(
    summary_lsa(4, "5.5.5.5", "2.2.2.2", "0.0.0.0", 0xffffff, 1),
  )
  a.externals.push(external_from("2.2.2.2", 0xfffffe, false))
  a.externals.push(external_from("5.5.5.5", 1, false))
  let table = RouteTable::compute([a], lid("1.1.1.1"), false, no_interface)
  assert_eq(table.routes.length(), 3)
  assert_eq(table.routes[1].cost, 16842749)
  assert_eq(chosen_external(table).cost, 16842749)
  assert_true(table.lookup(RouteRouter, lid("5.5.5.5"), 0) is None)
}

///|
test "16.2 only reachable area borders advertise usable summaries and area IDs must be unique" {
  let a = peer_area(0, "2.2.2.2", 8, false)
  let b = peer_area(7, "3.3.3.3", 2, false)
  let root = lid("1.1.1.1")
  let duplicate = try {
    let _ = RouteTable::compute([a, b, a], root, false, no_interface)
    ""
  } catch {
    err => err.field_name()
  }
  assert_eq(duplicate, "areas.area_id")
  let _ = a.db.insert(rlsa("4.4.4.4", true, false, []))
  let _ = a.db.insert(rlsa("5.5.5.5", false, true, []))
  for id in ["1.1.1.1", "3.3.3.3", "4.4.4.4", "5.5.5.5"] {
    let _ = a.db.insert(summary_lsa(3, "192.0.2.0", id, "255.255.255.0", 1, 1))
  }
  let _ = a.db.insert(summary_lsa(4, "7.7.7.7", "2.2.2.2", "0.0.0.1", 1, 1))
  let table = RouteTable::compute([b, a], root, false, no_interface)
  assert_eq(table.routes.length(), 2)
  let changed = summary_lsa(3, "192.0.2.0", "3.3.3.3", "255.255.255.0", 5, 1)
  let _ = b.db.insert(changed)
  table.incremental_summary(changed, 7)
  assert_eq(table.incremental_action, "summary_ignored")
  let unknown = try {
    table.incremental_summary(changed, 42)
    ""
  } catch {
    err => err.field_name()
  }
  assert_eq(unknown, "area_id")
  let full = RouteTable::compute([a, b], root, false, no_interface)
  assert_true(table.routes == full.routes)
}

///|
test "16.5-6 changing masks invalidates both keys and restores external fallback" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let initial = external_from("2.2.2.2", 5, false)
  let other = external_lsa(
    "203.0.113.0", "2.2.2.2", "255.255.255.0", 10, false, "0.0.0.0", 1,
  )
  a.externals.push(initial)
  a.externals.push(other)
  let table = RouteTable::compute([a], lid("1.1.1.1"), false, no_interface)
  let shadow = summary_lsa(3, "198.51.100.0", "2.2.2.2", "255.255.255.0", 50, 1)
  let _ = a.db.insert(shadow)
  table.incremental_summary(shadow, 0)
  let changed = external_from("2.2.2.2", 9, false)
  a.externals[0] = changed
  let examined = table.external_examined
  table.incremental_external(changed)
  assert_eq(table.external_examined, examined)
  assert_true(chosen_external(table).path_type == InterArea)
  assert_eq(chosen_external(table).cost, 55)
  let narrower = summary_lsa(
    3, "198.51.100.0", "2.2.2.2", "255.255.255.128", 4, 1,
  )
  let _ = a.db.insert(narrower)
  table.incremental_summary(shadow, 0)
  table.incremental_summary(narrower, 0)
  assert_true(chosen_external(table).path_type == Type1External)
  assert_eq(chosen_external(table).cost, 14)
  assert_eq(table.routes[1].mask, lid("255.255.255.128"))
  assert_eq(table.routes[1].cost, 9)
  let full = RouteTable::compute([a], table.root, false, no_interface)
  assert_true(table.routes == full.routes)
  let wider = external_lsa(
    "198.51.100.0", "2.2.2.2", "255.255.0.0", 8, true, "0.0.0.0", 1,
  )
  a.externals[0] = wider
  table.incremental_external(wider)
  table.incremental_external(changed)
  assert_true(
    table.lookup(RouteNetwork, lid("198.51.100.0"), lid("255.255.255.0"))
    is None,
  )
  let route = table
    .lookup(RouteNetwork, lid("198.51.0.0"), lid("255.255.0.0"))
    .unwrap()
  assert_eq(route.cost, 5)
  assert_eq(route.type2_cost, 8)
  let final_table = RouteTable::compute([a], table.root, false, no_interface)
  assert_true(table.routes == final_table.routes)
  assert_eq(table.dijkstra_runs, 1)
}

///|
test "16.5-6 seeded mixed updates agree with hand costs and full rebuild after each change" {
  // R reaches ABR A in 5. A announces ASBR X and a /24 covering the FA.
  // A local /16 in area 7 costs 9. ASBR B in area 7 supplies an E2 backup.
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(7, "3.3.3.3", 2, false)
  let _ = b.db.insert(
    rlsa("1.1.1.1", true, false, [
      rlink(PointToPoint, "3.3.3.3", "10.0.1.1", 2),
      rlink(StubNetwork, "192.0.0.0", "255.255.0.0", 9),
    ]),
  )
  let mut summary : Int32? = None
  let mut asbr : Int32? = None
  let mut via_fa = true
  let mut metric = 4
  let mut withdrawn = false
  a.externals.push(
    external_lsa(
      "198.51.100.0", "5.5.5.5", "255.255.255.0", metric, false, "192.0.2.42", 1,
    ),
  )
  b.externals.push(external_from("3.3.3.3", 3, true))
  let table = RouteTable::compute([b, a], lid("1.1.1.1"), false, no_interface)
  let mut state = 2328L
  for step in 0..<64 {
    state = (1664525L * state + 1013904223L) & 0xffffffffL
    let age = if (state & 0x30L) == 0 { 3600 } else { 1 }
    let value = ((state >> 8) % 64L).to_int() + 1
    match step % 3 {
      0 => {
        asbr = if age == 3600 { None } else { Some(value) }
        let changed = summary_lsa(
          4, "5.5.5.5", "2.2.2.2", "0.0.0.0", value, age,
        )
        let _ = a.db.insert(changed)
        table.incremental_summary(changed, 0)
      }
      1 => {
        summary = if age == 3600 { None } else { Some(value) }
        let changed = summary_lsa(
          3, "192.0.2.0", "2.2.2.2", "255.255.255.0", value, age,
        )
        let _ = a.db.insert(changed)
        table.incremental_summary(changed, 0)
      }
      _ => {
        via_fa = (state & 0x80L) == 0
        metric = value
        withdrawn = age == 3600
        let fa = if via_fa { "192.0.2.42" } else { "0.0.0.0" }
        let changed = external_lsa(
          "198.51.100.0", "5.5.5.5", "255.255.255.0", metric, false, fa, age,
        )
        a.externals[0] = changed
        table.incremental_external(changed)
      }
    }
    let route = chosen_external(table)
    if asbr is Some(distance) && !withdrawn {
      let internal = if !via_fa {
        5 + distance
      } else if summary is Some(specific) {
        5 + specific
      } else {
        9
      }
      let next = if via_fa && summary is None { lid("192.0.2.42") } else { 0L }
      assert_eq(route.path_type.name(), "type_1_external")
      assert_eq(route.cost, internal + metric)
      assert_eq(route.equal_paths[0].next_hop.next_router, next)
    } else {
      assert_true(route.path_type == Type2External)
      assert_eq(route.cost, 2)
      assert_eq(route.type2_cost, 3)
      assert_eq(route.area_id, 7L)
    }
    let full = RouteTable::compute([a, b], table.root, false, no_interface)
    assert_true(table.routes == full.routes)
  }
  assert_eq(table.dijkstra_runs, 2)
}

///|
test "16.1-2 a local route defeats a cheaper summary and keeps the best area" {
  let a = peer_area(0, "2.2.2.2", 1, false)
  let b = peer_area(42, "3.3.3.3", 2, false)
  let _ = a.db.insert(
    rlsa("2.2.2.2", true, true, [
      rlink(PointToPoint, "1.1.1.1", "10.0.0.2", 32),
      rlink(StubNetwork, "198.51.100.0", "255.255.255.0", 30),
    ]),
  )
  let _ = b.db.insert(
    rlsa("3.3.3.3", true, true, [
      rlink(PointToPoint, "1.1.1.1", "10.0.0.3", 32),
      rlink(StubNetwork, "198.51.100.0", "255.255.255.0", 10),
    ]),
  )
  let _ = a.db.insert(
    summary_lsa(3, "198.51.100.0", "2.2.2.2", "255.255.255.0", 1, 1),
  )
  for areas in [[a, b], [b, a]] {
    let table = RouteTable::compute(areas, lid("1.1.1.1"), false, no_interface)
    let route = table
      .lookup(RouteNetwork, lid("198.51.100.0"), lid("255.255.255.0"))
      .unwrap()
    assert_eq(route.path_type.name(), "intra_area")
    assert_eq(route.cost, 12)
    assert_eq(route.area_id, 42L)
    assert_eq(route.equal_paths.length(), 1)
  }
}

///|
test "route paths from legacy next hops sort by interface and peer without mutating the caller" {
  let legacy : SpfRoute = {
    destination_kind: RouteRouter,
    destination_id: 12,
    mask: 0,
    cost: 5,
    next_hops: [
      { interface: 9L, next_router: 7L, },
      { interface: 2L, next_router: 6L, },
      { interface: 2L, next_router: 3L, },
    ],
    lsa_origin: "",
    equal_paths: [],
  }
  let paths = legacy.paths()
  let merged = merge_route_paths(paths, [paths[1]])
  assert_eq(merged.length(), 3)
  assert_eq(merged[0].next_hop.next_router, 3L)
  assert_eq(merged[1].next_hop.next_router, 6L)
  assert_eq(merged[2].next_hop.interface, 9L)
  assert_eq(merged[0].advertising_router, 0L)
  assert_eq(paths[0].next_hop.interface, 9L)
}

///|
test "11 and 16.8 equal intra-area prefixes keep one associated area including FA resolution" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(42, "3.3.3.3", 2, false)
  let _ = a.db.insert(
    rlsa("2.2.2.2", true, true, [
      rlink(PointToPoint, "1.1.1.1", "10.0.0.2", 2),
      rlink(StubNetwork, "192.0.2.0", "255.255.255.0", 4),
    ]),
  )
  let _ = b.db.insert(
    rlsa("3.3.3.3", true, true, [
      rlink(PointToPoint, "1.1.1.1", "10.1.0.2", 4),
      rlink(StubNetwork, "192.0.2.0", "255.255.255.0", 7),
    ]),
  )
  b.externals.push(
    external_lsa(
      "198.51.100.0", "3.3.3.3", "255.255.255.0", 8, false, "192.0.2.42", 1,
    ),
  )
  for areas in [[a, b], [b, a]] {
    let table = RouteTable::compute(areas, lid("1.1.1.1"), false, no_interface)
    let internal = table
      .lookup(RouteNetwork, lid("192.0.2.0"), lid("255.255.255.0"))
      .unwrap()
    assert_eq(internal.cost, 9)
    assert_eq(internal.area_id, 0L)
    assert_eq(internal.equal_paths.length(), 1)
    assert_eq(internal.equal_paths[0].advertising_router, lid("2.2.2.2"))
    let external = chosen_external(table)
    assert_eq(external.cost, 17)
    assert_eq(external.equal_paths.length(), 1)
    assert_eq(external.equal_paths[0].area_id, 0L)
    assert_eq(external.equal_paths[0].advertising_router, lid("3.3.3.3"))
  }
}

///|
test "16.3 transit cannot revive unreachable Type 3 and 4 targets but adds an equal-cost path" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(42, "3.3.3.3", 3, true)
  let _ = b.db.insert(
    summary_lsa(3, "192.0.2.0", "3.3.3.3", "255.255.255.0", 4, 1),
  )
  let _ = b.db.insert(summary_lsa(4, "5.5.5.5", "3.3.3.3", "0.0.0.0", 4, 1))
  a.externals.push(external_from("5.5.5.5", 4, false))
  let table = RouteTable::compute([b, a], lid("1.1.1.1"), false, no_interface)
  assert_eq(table.routes.length(), 2)
  for age in [1, 3600, 1] {
    let net = summary_lsa(3, "192.0.2.0", "2.2.2.2", "255.255.255.0", 2, age)
    let asbr = summary_lsa(4, "5.5.5.5", "2.2.2.2", "0.0.0.0", 2, age)
    for change in [net, asbr] {
      let _ = a.db.insert(change)
      table.incremental_summary(change, 0)
      let full = RouteTable::compute([a, b], table.root, false, no_interface)
      assert_true(table.routes == full.routes)
    }
    if age == 3600 {
      assert_eq(table.routes.length(), 2)
    } else {
      assert_eq(table.routes.length(), 5)
      let route = table
        .lookup(RouteNetwork, lid("192.0.2.0"), lid("255.255.255.0"))
        .unwrap()
      assert_eq(route.cost, 7)
      assert_eq(route.area_id, 0L)
      assert_eq(route.equal_paths.length(), 2)
      assert_eq(route.equal_paths[0].area_id, 0L)
      assert_eq(route.equal_paths[1].area_id, 42L)
      let external = chosen_external(table)
      assert_eq(external.cost, 11)
      assert_eq(external.equal_paths.length(), 2)
    }
  }
  assert_eq(table.dijkstra_runs, 2)
}

///|
test "16.5-6 both mask notification orders refresh the FA and retire a stale AS-wide copy" {
  for old_first in [true, false] {
    let a = peer_area(0, "2.2.2.2", 5, false)
    let b = peer_area(7, "3.3.3.3", 2, false)
    let wide = summary_lsa(3, "192.0.3.0", "2.2.2.2", "255.255.0.0", 4, 1)
    let narrow = summary_lsa(3, "192.0.3.0", "2.2.2.2", "255.255.255.0", 1, 1)
    let _ = a.db.insert(wide)
    let _ = a.db.insert(summary_lsa(3, "0.0.0.0", "2.2.2.2", "0.0.0.0", 12, 1))
    let old = external_lsa(
      "198.51.100.177", "2.2.2.2", "255.255.255.0", 7, false, "192.0.2.42", 1,
    )
    let changed = external_lsa(
      "198.51.100.177", "2.2.2.2", "255.255.255.128", 8, false, "192.0.2.42", 1,
    )
    let revised = {
      ..changed,
      header: { ..changed.header, sequence: 2147483650L, },
    }
    let flush = { ..revised, header: { ..revised.header, ls_age: 3600, }, }
    a.externals.push(old)
    b.externals.push(old)
    b.externals.push(external_from("3.3.3.3", 3, true))
    let table = RouteTable::compute([b, a], lid("1.1.1.1"), false, no_interface)
    assert_eq(chosen_external(table).cost, 16)
    let _ = a.db.insert(narrow)
    for key in (if old_first { [wide, narrow] } else { [narrow, wide] }) {
      table.incremental_summary(key, 0)
    }
    // The /24 no longer covers .2.42. Resolve it via the default at 5 + 12.
    assert_eq(chosen_external(table).cost, 24)
    let full1 = RouteTable::compute([a, b], table.root, false, no_interface)
    assert_true(table.routes == full1.routes)
    a.externals[0] = revised
    for key in (if old_first { [old, revised] } else { [revised, old] }) {
      table.incremental_external(key)
    }
    let fallback = chosen_external(table)
    assert_eq(fallback.path_type.name(), "type_2_external")
    assert_eq(fallback.cost, 2)
    assert_eq(fallback.type2_cost, 3)
    let net = lid("198.51.100.128")
    let mask = lid("255.255.255.128")
    assert_eq(table.lookup(RouteNetwork, net, mask).unwrap().cost, 25)
    let full2 = RouteTable::compute([a, b], table.root, false, no_interface)
    assert_true(table.routes == full2.routes)
    a.externals[0] = flush
    table.incremental_external(flush)
    assert_true(table.lookup(RouteNetwork, net, mask) is None)
    assert_true(chosen_external(table) == fallback)
    let full3 = RouteTable::compute([a, b], table.root, false, no_interface)
    assert_true(table.routes == full3.routes)
    assert_eq(table.dijkstra_runs, 2)
  }
}

///|
test "16.1 a 257-edge asymmetric chain can cross the 24-bit advertised infinity boundary" {
  let base = lid("10.0.0.1")
  let db = @lsdb.Lsdb::new()
  for i in 0..<258 {
    let id = base + (257 - i).to_int64()
    let links = []
    if id > base {
      links.push(
        rlink(PointToPoint, @bytes.dotted_quad(id - 1L), "10.1.0.1", 1),
      )
    }
    if i > 0 {
      links.push(
        rlink(PointToPoint, @bytes.dotted_quad(id + 1L), "10.1.0.2", 65535),
      )
    }
    let _ = db.insert(
      rlsa(@bytes.dotted_quad(id), false, i == 0 || i == 257, links),
    )
  }
  let forward = compute_spf(db, base, no_interface)
  assert_eq(forward.vertices.length(), 258)
  assert_eq(forward.routes.length(), 1)
  assert_eq(forward.routes[0].cost, 16842495)
  assert_eq(forward.routes[0].next_hops[0].interface, lid("10.1.0.2"))
  let reverse = compute_spf(db, base + 257L, no_interface)
  assert_eq(reverse.routes[0].cost, 257)
  assert_eq(reverse.routes[0].next_hops[0].interface, lid("10.1.0.1"))
}
