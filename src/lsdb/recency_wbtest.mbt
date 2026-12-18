///|
fn header_at(sequence : Int64, checksum : Int32, age : Int32) -> @lsa.LsaHeader {
  {
    ls_age: age,
    options: 2,
    ls_type: @lsa.LsaType::Network,
    link_state_id: 0x01010101L,
    advertising_router: 0x02020202L,
    sequence,
    checksum,
    length: 24,
  }
}

///|
test "signed sequence comparison sees the first sequence as oldest" {
  assert_true(
    match
      compare_recency(
        header_at(0x80000001L, 1, 0),
        header_at(0x7fffffffL, 1, 0),
      ) {
      Older => true
      _ => false
    },
  )
  assert_true(
    match
      compare_recency(
        header_at(0x7fffffffL, 1, 0),
        header_at(0x80000001L, 1, 0),
      ) {
      Newer => true
      _ => false
    },
  )
  assert_eq(next_sequence(0x7fffffffL), None)
  assert_eq(next_sequence(0x80000001L), Some(0x80000002L))
  assert_true(
    try {
      validate_sequence(0x80000000L)
      false
    } catch {
      _ => true
    },
  )
}

///|
test "checksum, MaxAge and MaxAgeDiff follow the exact 13.1 order" {
  assert_true(
    match compare_recency(header_at(1, 2, 2000), header_at(1, 1, 0)) {
      Newer => true
      _ => false
    },
  )
  assert_true(
    match compare_recency(header_at(1, 1, 3600), header_at(1, 1, 0)) {
      Newer => true
      _ => false
    },
  )
  assert_true(
    match compare_recency(header_at(1, 1, 901), header_at(1, 1, 0)) {
      Older => true
      _ => false
    },
  )
  assert_true(
    match compare_recency(header_at(1, 1, 0), header_at(1, 1, 901)) {
      Newer => true
      _ => false
    },
  )
  assert_true(
    match compare_recency(header_at(1, 1, 900), header_at(1, 1, 0)) {
      Same => true
      _ => false
    },
  )
}

///|
test "age saturates at MaxAge and refuses impossible elapsed values" {
  assert_eq(age_lsa(3500, 99), 3599)
  assert_eq(age_lsa(3500, 100), 3600)
  assert_eq(age_lsa(3500, 100000), 3600)
  assert_true(
    try {
      let _ = age_lsa(3601, 0)
      false
    } catch {
      _ => true
    },
  )
}

///|
fn lsa_at(
  sequence : Int64,
  checksum : Int32,
  age : Int32,
  mask : Int64,
) -> @lsa.Lsa {
  {
    header: {
      ls_age: age,
      options: 2,
      ls_type: @lsa.LsaType::Network,
      link_state_id: 0x01010101L,
      advertising_router: 0x02020202L,
      sequence,
      checksum,
      length: 24,
    },
    body: @lsa.LsaBody::Network({ network_mask: mask, attached_routers: [], }),
  }
}

///|
test "install replaces only newer instances and never lets an old copy overwrite" {
  let db = Lsdb::new()
  assert_true(
    match db.install(lsa_at(0x80000002L, 7, 1, 0xffffff00L)) {
      InstalledNew => true
      _ => false
    },
  )
  assert_true(
    match db.install(lsa_at(0x80000001L, 9, 0, 0L)) {
      RejectedOlder => true
      _ => false
    },
  )
  assert_eq(db.length(), 1)
  assert_eq(
    db.lookup(2, 0x01010101L, 0x02020202L).unwrap().header.sequence,
    0x80000002L,
  )
  assert_eq(
    db.lookup(2, 0x01010101L, 0x02020202L).unwrap().body
    is @lsa.LsaBody::Network(_),
    true,
  )
  assert_true(
    match db.install(lsa_at(0x80000002L, 7, 1, 0xffffff00L)) {
      IgnoredSame => true
      _ => false
    },
  )
  assert_true(
    match db.install(lsa_at(0x80000002L, 8, 1, 0xffff0000L)) {
      ReplacedNewer => true
      _ => false
    },
  )
}

///|
test "routing content changes ignore sequence and ordinary aging" {
  let a = lsa_at(0x80000001L, 1, 0, 0xffffff00L)
  let b = lsa_at(0x7fffffffL, 65535, 500, 0xffffff00L)
  let c = lsa_at(0x7fffffffL, 65535, 3600, 0xffffff00L)
  let d = lsa_at(0x7fffffffL, 65535, 500, 0xffff0000L)
  assert_false(routing_content_changed(a, b))
  assert_true(routing_content_changed(b, c))
  assert_true(routing_content_changed(b, d))
}

///|
test "invalid LSA sequence numbers have no successor" {
  assert_eq(next_sequence(-1L), None)
  assert_eq(next_sequence(0x80000000L), None)
  assert_eq(next_sequence(0x100000000L), None)
  assert_eq(next_sequence(0xffffffffL), Some(0L))
}
