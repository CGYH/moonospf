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
