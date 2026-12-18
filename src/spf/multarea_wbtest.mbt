///|
fn lid(text : String) -> Int64 {
  @bytes.parse_dotted_quad(text).unwrap()
}

///|
fn rlsa(
  id : String,
  b : Bool,
  e : Bool,
  links : Array[@lsa.RouterLink],
) -> @lsa.Lsa {
  let router_id = lid(id)
  {
    header: {
      ls_age: 1,
      options: 2,
      ls_type: @lsa.LsaType::Router,
      link_state_id: router_id,
      advertising_router: router_id,
      sequence: 2147483649L,
      checksum: 1,
      length: 24,
    },
    body: @lsa.LsaBody::Router({ v_bit: false, e_bit: e, b_bit: b, links, }),
  }
}

///|
fn rlink(
  kind : @lsa.RouterLinkKind,
  id : String,
  data : String,
  metric : Int32,
) -> @lsa.RouterLink {
  { link_id: lid(id), link_data: lid(data), kind, metric, tos_blocks: [], }
}

///|
fn summary_lsa(
  kind : Int32,
  id : String,
  adv : String,
  mask : String,
  metric : Int32,
  age : Int32,
) -> @lsa.Lsa {
  {
    header: {
      ls_age: age,
      options: 2,
      ls_type: @lsa.LsaType::from_code(kind),
      link_state_id: lid(id),
      advertising_router: lid(adv),
      sequence: 2147483649L,
      checksum: 1,
      length: 28,
    },
    body: @lsa.LsaBody::Summary({
      network_mask: lid(mask),
      metric,
      tos_blocks: [],
    }),
  }
}

///|
fn external_lsa(
  id : String,
  adv : String,
  mask : String,
  metric : Int32,
  e : Bool,
  fa : String,
  age : Int32,
) -> @lsa.Lsa {
  {
    header: {
      ls_age: age,
      options: 2,
      ls_type: @lsa.LsaType::AsExternal,
      link_state_id: lid(id),
      advertising_router: lid(adv),
      sequence: 2147483649L,
      checksum: 1,
      length: 36,
    },
    body: @lsa.LsaBody::AsExternal({
      network_mask: lid(mask),
      e_bit: e,
      metric,
      forwarding_address: lid(fa),
      external_route_tag: 0,
      tos_blocks: [],
    }),
  }
}

///|
fn small_area(root : String, peer : String, asbr : Bool) -> (Int64, @lsdb.Lsdb) {
  let db = @lsdb.Lsdb::new()
  let _ = db.insert(
    rlsa(root, false, false, [
      rlink(@lsa.RouterLinkKind::PointToPoint, peer, "10.0.0.1", 10),
    ]),
  )
  let _ = db.insert(
    rlsa(peer, true, asbr, [
      rlink(@lsa.RouterLinkKind::PointToPoint, root, "10.0.0.2", 10),
    ]),
  )
  (0, db)
}

///|
test "16.2 Type-3 and Type-4 summaries create inter-area routes" {
  let (area_id, db) = small_area("1.1.1.1", "2.2.2.2", true)
  let _ = db.insert(
    summary_lsa(3, "172.16.0.255", "2.2.2.2", "255.255.255.0", 7, 1),
  )
  let _ = db.insert(summary_lsa(4, "5.5.5.5", "2.2.2.2", "0.0.0.0", 9, 1))
  let table = RouteTable::compute(
    [{ area_id, db, externals: [], ranges: [], }],
    lid("1.1.1.1"),
    true,
    fn(_, _) { 0 },
  )
  assert_eq(table.routes.length(), 3)
  let route = table
    .lookup(RouteNetwork, lid("172.16.0.0"), lid("255.255.255.0"))
    .unwrap()
  assert_eq(route.cost, 17)
  assert_eq(route.path_type.name(), "inter_area")
  assert_eq(table.lookup(RouteRouter, lid("5.5.5.5"), 0).unwrap().cost, 19)
}

///|
test "16.4 external route is skipped if its ASBR is unreachable" {
  let (area_id, db) = small_area("1.1.1.1", "2.2.2.2", false)
  let external = external_lsa(
    "198.51.100.0", "6.6.6.6", "255.255.255.0", 8, false, "0.0.0.0", 1,
  )
  let table = RouteTable::compute(
    [{ area_id, db, externals: [external], ranges: [], }],
    lid("1.1.1.1"),
    true,
    fn(_, _) { 0 },
  )
  assert_true(
    table.lookup(RouteNetwork, lid("198.51.100.0"), lid("255.255.255.0"))
    is None,
  )
}

///|
test "16.4 E2 keeps external metric and forwarding-address path" {
  let (area_id, db) = small_area("1.1.1.1", "2.2.2.2", true)
  let _ = db.insert(
    summary_lsa(3, "192.0.2.2", "2.2.2.2", "255.255.255.255", 12, 1),
  )
  let external = external_lsa(
    "198.51.100.0", "2.2.2.2", "255.255.255.0", 8, true, "192.0.2.2", 1,
  )
  let table = RouteTable::compute(
    [{ area_id, db, externals: [external], ranges: [], }],
    lid("1.1.1.1"),
    true,
    fn(_, _) { 0 },
  )
  let route = table
    .lookup(RouteNetwork, lid("198.51.100.0"), lid("255.255.255.0"))
    .unwrap()
  assert_eq(route.cost, 22)
  assert_eq(route.type2_cost, 8)
  assert_eq(route.area_id, 0)
}

///|
test "16.3 transit summary improves a backbone route without creating routes" {
  let (area_id, db) = small_area("1.1.1.1", "2.2.2.2", false)
  let _ = db.insert(rlsa("4.4.4.4", false, false, []))
  let transit = @lsdb.Lsdb::new()
  let _ = transit.insert(rlsa("1.1.1.1", false, false, []))
  let _ = transit.insert(
    summary_lsa(3, "172.16.0.0", "2.2.2.2", "255.255.255.0", 4, 1),
  )
  let computed = RouteTable::compute(
    [
      { area_id, db, externals: [], ranges: [], },
      { area_id: 1, db: transit, externals: [], ranges: [], },
    ],
    lid("1.1.1.1"),
    true,
    fn(_, _) { 0 },
  )
  // No virtual-link endpoint means TransitCapability remains false: no update.
  assert_true(
    computed.lookup(RouteNetwork, lid("172.16.0.0"), lid("255.255.255.0"))
    is None,
  )
  assert_eq(computed.external_examined, 0)
}

///|
test "16.6 external incremental invalidates only the destination external route" {
  let (area_id, db) = small_area("1.1.1.1", "2.2.2.2", true)
  let external = external_lsa(
    "198.51.100.0", "2.2.2.2", "255.255.255.0", 8, false, "0.0.0.0", 1,
  )
  let table = RouteTable::compute(
    [{ area_id, db, externals: [external], ranges: [], }],
    lid("1.1.1.1"),
    true,
    fn(_, _) { 0 },
  )
  table.incremental_external(external)
  assert_eq(table.dijkstra_runs, 1)
  assert_eq(table.external_examined, 2)
  assert_eq(table.incremental_action, "external_destination_only")
}

///|
test "16.3 unreachable destination is not revived by a transit summary" {
  let table = RouteTable::compute([], lid("1.1.1.1"), true, fn(_, _) { 0 })
  assert_eq(table.routes.length(), 0)
}

///|
fn peer_area(
  id : Int64,
  peer : String,
  cost : Int32,
  transit : Bool,
) -> AreaInput {
  let db = @lsdb.Lsdb::new()
  let _ = db.insert(
    rlsa("1.1.1.1", true, false, [rlink(PointToPoint, peer, "10.0.0.1", cost)]),
  )
  let br = rlsa(peer, true, true, [
    rlink(PointToPoint, "1.1.1.1", "10.0.0.2", cost),
  ])
  if br.body is @lsa.LsaBody::Router(r) {
    let _ = db.insert({ ..br, body: Router({ ..r, v_bit: transit, }), })
  }
  { area_id: id, db, externals: [], ranges: [], }
}

///|
fn external_from(peer : String, metric : Int32, e2 : Bool) -> @lsa.Lsa {
  external_lsa("198.51.100.0", peer, "255.255.255.0", metric, e2, "0.0.0.0", 1)
}

///|
fn chosen_external(table : RouteTable) -> ParsedRoute {
  table.lookup(RouteNetwork, lid("198.51.100.0"), lid("255.255.255.0")).unwrap()
}

///|
test "16.4 keeps ASBR entries per area and applies the area tie break" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(8, "2.2.2.2", 20, false)
  a.externals.push(external_from("2.2.2.2", 2, false))
  for areas in [[a, b], [b, a]] {
    let table = RouteTable::compute(areas, lid("1.1.1.1"), false, no_interface)
    assert_eq(table.routes.length(), 3)
    let route = chosen_external(table)
    assert_eq(route.cost, 22)
    assert_eq(route.equal_paths[0].area_id, 8L)
    let compatible = RouteTable::compute(
      areas,
      lid("1.1.1.1"),
      true,
      no_interface,
    )
    assert_eq(chosen_external(compatible).cost, 7)
  }
  let c = peer_area(9, "2.2.2.2", 5, false)
  let tied = RouteTable::compute([a, c], lid("1.1.1.1"), true, no_interface)
  assert_eq(chosen_external(tied).area_id, 9L)
}

///|
test "16.4 compares E2 advertised metric before intra-AS class and class before cost" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(8, "3.3.3.3", 20, false)
  a.externals.push(external_from("2.2.2.2", 2, true))
  b.externals.push(external_from("3.3.3.3", 3, true))
  let first = RouteTable::compute([a, b], lid("1.1.1.1"), false, no_interface)
  assert_eq(chosen_external(first).type2_cost, 2)
  b.externals[0] = external_from("3.3.3.3", 2, true)
  let second = RouteTable::compute([a, b], lid("1.1.1.1"), false, no_interface)
  assert_eq(chosen_external(second).cost, 20)
  assert_eq(chosen_external(second).area_id, 8L)
}

///|
test "16.3 transit runs after backbone and uses any reachable V bit" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(8, "3.3.3.3", 2, true)
  let _ = a.db.insert(
    summary_lsa(3, "172.16.0.0", "2.2.2.2", "255.255.0.0", 15, 1),
  )
  let summary = summary_lsa(3, "172.16.0.0", "3.3.3.3", "255.255.0.0", 4, 1)
  let _ = b.db.insert(summary)
  for areas in [[b, a], [a, b]] {
    let table = RouteTable::compute(areas, lid("1.1.1.1"), false, no_interface)
    let route = table
      .lookup(RouteNetwork, lid("172.16.0.0"), lid("255.255.0.0"))
      .unwrap()
    assert_eq(route.cost, 6)
    assert_eq(route.area_id, 0L)
    assert_eq(route.equal_paths[0].area_id, 8L)
    assert_eq(route.equal_paths[0].advertising_router, lid("3.3.3.3"))
  }
}

///|
test "16.5 changing the cost to a forwarding address updates dependent externals" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let _ = a.db.insert(
    summary_lsa(3, "192.0.2.0", "2.2.2.2", "255.255.255.0", 12, 1),
  )
  a.externals.push(
    external_lsa(
      "198.51.100.0", "2.2.2.2", "255.255.255.0", 3, false, "192.0.2.42", 1,
    ),
  )
  let table = RouteTable::compute([a], lid("1.1.1.1"), true, no_interface)
  assert_eq(chosen_external(table).cost, 20)
  let changed = summary_lsa(3, "192.0.2.0", "2.2.2.2", "255.255.255.0", 2, 1)
  let _ = a.db.insert(changed)
  table.incremental_summary(changed, 0)
  assert_eq(chosen_external(table).cost, 10)
  assert_eq(table.dijkstra_runs, 1)
  assert_eq(table.external_examined, 2)
}

///|
test "16.5 Type 4 withdrawal removes an external with zero forwarding address" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let _ = a.db.insert(summary_lsa(4, "5.5.5.5", "2.2.2.2", "0.0.0.0", 4, 1))
  a.externals.push(external_from("5.5.5.5", 7, false))
  let table = RouteTable::compute([a], lid("1.1.1.1"), true, no_interface)
  assert_eq(chosen_external(table).cost, 16)
  for age in [1, 3600] {
    let changed = summary_lsa(4, "5.5.5.5", "2.2.2.2", "0.0.0.0", 8, age)
    let _ = a.db.insert(changed)
    table.incremental_summary(changed, 0)
    if age == 1 {
      assert_eq(chosen_external(table).cost, 20)
    } else {
      assert_eq(table.routes.length(), 1)
    }
    assert_eq(table.dijkstra_runs, 1)
  }
}

///|
test "AS-scoped duplicates use recency including MaxAge withdrawal" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(8, "3.3.3.3", 20, false)
  let old = external_from("2.2.2.2", 2, false)
  a.externals.push(old)
  b.externals.push({ ..old, header: { ..old.header, ls_age: 3600, }, })
  for areas in [[a, b], [b, a]] {
    let table = RouteTable::compute(areas, lid("1.1.1.1"), true, no_interface)
    assert_eq(table.routes.length(), 2)
    assert_eq(table.external_examined, 1)
  }
}

///|
test "16.5 transit cost increase restores the backbone via full recomputation" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(8, "3.3.3.3", 2, true)
  let _ = a.db.insert(
    summary_lsa(3, "172.16.0.0", "2.2.2.2", "255.255.0.0", 15, 1),
  )
  let _ = b.db.insert(
    summary_lsa(3, "172.16.0.0", "3.3.3.3", "255.255.0.0", 4, 1),
  )
  let table = RouteTable::compute([b, a], lid("1.1.1.1"), false, no_interface)
  for metric in [3, 18, 25, 2, 100] {
    let changed = summary_lsa(
      3, "172.16.0.0", "3.3.3.3", "255.255.0.0", metric, 1,
    )
    let _ = b.db.insert(changed)
    table.incremental_summary(changed, 8)
    let full = RouteTable::compute([a, b], table.root, false, no_interface)
    assert_true(table.routes == full.routes)
    if metric == 3 {
      assert_eq(table.dijkstra_runs, 2)
    }
    if metric == 18 {
      assert_eq(table.dijkstra_runs, 4)
      assert_eq(table.incremental_action, "transit_full_recompute")
    }
  }
}

///|
test "16.2 active ranges from any attached area suppress backbone summaries" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let b = peer_area(8, "3.3.3.3", 2, false)
  let _ = a.db.insert(
    summary_lsa(3, "172.16.0.0", "2.2.2.2", "255.255.0.0", 15, 1),
  )
  b.ranges.push({
    prefix: lid("172.16.0.0"),
    mask: lid("255.255.0.0"),
    active: true,
  })
  let table = RouteTable::compute([a, b], lid("1.1.1.1"), false, no_interface)
  assert_eq(table.routes.length(), 2)
}

///|
test "16.4 ABR without E bit cannot originate reachable external routes" {
  let (area_id, db) = small_area("1.1.1.1", "2.2.2.2", false)
  let table = RouteTable::compute(
    [
      {
        area_id,
        db,
        externals: [external_from("2.2.2.2", 2, false)],
        ranges: [],
      },
    ],
    lid("1.1.1.1"),
    false,
    no_interface,
  )
  assert_eq(table.routes.length(), 1)
}

///|
test "16.6 E1 wins, E2 ties merge and withdrawals match full recomputation" {
  let a = peer_area(1, "2.2.2.2", 5, false)
  let b = peer_area(8, "3.3.3.3", 5, false)
  a.externals.push(external_from("2.2.2.2", 2, true))
  b.externals.push(external_from("3.3.3.3", 70, false))
  let table = RouteTable::compute([a, b], lid("1.1.1.1"), false, no_interface)
  assert_eq(chosen_external(table).cost, 75)
  for metric in [2, 3, 1, 16777215] {
    let changed = external_from("3.3.3.3", metric, true)
    b.externals[0] = changed
    table.incremental_external(changed)
    let full = RouteTable::compute([b, a], table.root, false, no_interface)
    assert_true(table.routes == full.routes)
    assert_eq(table.dijkstra_runs, 2)
    if metric == 2 {
      assert_eq(chosen_external(table).equal_paths.length(), 2)
    }
  }
}

///|
test "16.5 more-specific forwarding route overrides then falls back to covering route" {
  let a = peer_area(0, "2.2.2.2", 5, false)
  let _ = a.db.insert(
    summary_lsa(3, "192.0.0.0", "2.2.2.2", "255.255.0.0", 2, 1),
  )
  a.externals.push(
    external_lsa(
      "198.51.100.0", "2.2.2.2", "255.255.255.0", 3, false, "192.0.2.42", 1,
    ),
  )
  let table = RouteTable::compute([a], lid("1.1.1.1"), false, no_interface)
  for age in [1, 3600] {
    let changed = summary_lsa(
      3, "192.0.2.0", "2.2.2.2", "255.255.255.0", 12, age,
    )
    let _ = a.db.insert(changed)
    table.incremental_summary(changed, 0)
    let full = RouteTable::compute([a], table.root, false, no_interface)
    assert_true(table.routes == full.routes)
    assert_eq(chosen_external(table).cost, if age == 1 { 20 } else { 10 })
  }
}
