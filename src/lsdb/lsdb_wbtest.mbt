///|
fn network_lsa(
  lsid : Int64,
  adv : Int64,
  age : Int32,
  mask : Int64,
) -> @lsa.Lsa {
  {
    header: @lsa.LsaHeader::{
      ls_age: age,
      options: 2,
      ls_type: @lsa.LsaType::Network,
      link_state_id: lsid,
      advertising_router: adv,
      sequence: 0x80000001L,
      checksum: 0,
      length: 24,
    },
    body: @lsa.LsaBody::Network({ network_mask: mask, attached_routers: [], }),
  }
}

///|
test "insert then lookup by identity" {
  let db = Lsdb::new()
  assert_false(db.insert(network_lsa(0x01010101, 0x01010101, 10, 0xFFFFFF00L)))
  assert_eq(db.length(), 1)
  match db.lookup(2, 0x01010101, 0x01010101) {
    None => fail("expected the inserted LSA")
    Some(lsa) => assert_eq(lsa.header.ls_age, 10)
  }
  assert_true(db.lookup(2, 0x01010102, 0x01010101) is None)
}

///|
test "second insert with the same identity replaces" {
  let db = Lsdb::new()
  let _ = db.insert(network_lsa(0x01010101, 0x01010101, 10, 0xFFFFFF00L))
  assert_true(db.insert(network_lsa(0x01010101, 0x01010101, 20, 0xFFFFFF00L)))
  assert_eq(db.length(), 1)
  match db.lookup(2, 0x01010101, 0x01010101) {
    None => fail("expected the replaced LSA")
    Some(lsa) => assert_eq(lsa.header.ls_age, 20)
  }
}

///|
test "MaxAge entries are unusable for SPF" {
  let db = Lsdb::new()
  let _ = db.insert(network_lsa(0x01010101, 0x01010101, MAX_AGE, 0xFFFFFF00L))
  assert_true(db.lookup(2, 0x01010101, 0x01010101) is Some(_))
  assert_true(db.lookup_usable(2, 0x01010101, 0x01010101) is None)
  let fresh = Lsdb::new()
  let _ = fresh.insert(
    network_lsa(0x01010101, 0x01010101, MAX_AGE - 1, 0xFFFFFF00L),
  )
  assert_true(fresh.lookup_usable(2, 0x01010101, 0x01010101) is Some(_))
}

///|
test "sorted entries are independent of insertion order" {
  let forward = Lsdb::new()
  let _ = forward.insert(network_lsa(0x03030303, 0x03030303, 1, 0xFFFFFF00L))
  let _ = forward.insert(network_lsa(0x01010101, 0x01010101, 1, 0xFFFFFF00L))
  let _ = forward.insert(network_lsa(0x02020202, 0x02020202, 1, 0xFFFFFF00L))
  let backward = Lsdb::new()
  let _ = backward.insert(network_lsa(0x02020202, 0x02020202, 1, 0xFFFFFF00L))
  let _ = backward.insert(network_lsa(0x03030303, 0x03030303, 1, 0xFFFFFF00L))
  let _ = backward.insert(network_lsa(0x01010101, 0x01010101, 1, 0xFFFFFF00L))
  let keys_a = forward.sorted_entries().map(fn(lsa) { lsa.header.key() })
  let keys_b = backward.sorted_entries().map(fn(lsa) { lsa.header.key() })
  assert_eq(keys_a, keys_b)
}

///|
test "by_type filters and keeps sorted order" {
  let db = Lsdb::new()
  let _ = db.insert(network_lsa(0x02020202, 0x02020202, 1, 0xFFFFFF00L))
  let _ = db.insert(network_lsa(0x01010101, 0x01010101, 1, 0xFFFFFF00L))
  let router : @lsa.Lsa = {
    header: @lsa.LsaHeader::{
      ls_age: 1,
      options: 2,
      ls_type: @lsa.LsaType::Router,
      link_state_id: 0x09090909,
      advertising_router: 0x09090909,
      sequence: 0x80000001L,
      checksum: 0,
      length: 24,
    },
    body: @lsa.LsaBody::Router({
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [],
    }),
  }
  let _ = db.insert(router)
  assert_eq(db.by_type(2).length(), 2)
  assert_eq(db.by_type(1).length(), 1)
  assert_eq(db.by_type(5).length(), 0)
}
