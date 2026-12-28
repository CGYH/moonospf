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

///|
test "database equality uses the numeric wire identity even for public enum aliases" {
  let db = Lsdb::new()
  let first = lsa_at(INITIAL_SEQUENCE, 1, 10, 0xffffff00L)
  let noncanonical = {
    ..first,
    header: {
      ..first.header,
      ls_type: @lsa.LsaType::Other(2),
      sequence: INITIAL_SEQUENCE + 1,
    },
  }
  assert_true(db.install(first) is InstalledNew)
  assert_true(db.install(noncanonical) is ReplacedNewer)
  assert_eq(db.length(), 1)
  assert_eq(
    db
    .lookup(2, first.header.link_state_id, first.header.advertising_router)
    .unwrap().header.sequence,
    INITIAL_SEQUENCE + 1,
  )
}

///|
test "withdrawal wins ties but a higher sequence restores reachability in every order" {
  let a = lsa_at(0xffffffffL, 65535, 0, 0xffffff00L)
  let flush = lsa_at(0xffffffffL, 65535, MAX_AGE, 0xffffff00L)
  let b = lsa_at(0, 1, 0, 0xffffff00L)
  let db = Lsdb::new()
  assert_true(db.install(a) is InstalledNew)
  assert_true(db.install(flush) is ReplacedNewer)
  assert_true(
    db.lookup_usable(2, a.header.link_state_id, a.header.advertising_router)
    is None,
  )
  assert_true(db.install(a) is RejectedOlder)
  assert_true(db.install(flush) is IgnoredSame)
  for
    group in [
      [flush, a, b],
      [a, flush, b],
      [b, a, flush],
      [flush, b, a],
      [a, b, flush],
      [b, flush, a],
    ] {
    let fresh = Lsdb::new()
    for lsa in group {
      let _ = fresh.install(lsa)
    }
    let current = fresh
      .lookup_usable(2, a.header.link_state_id, a.header.advertising_router)
      .unwrap()
    assert_eq(current.header.sequence, 0L)
    assert_eq(fresh.length(), 1)
  }
}

///|
test "identity, content and age boundaries are independent" {
  let original = lsa_at(1, 1, 0, 0L)
  let h = original.header
  for
    other in [
      { ..h, link_state_id: 1L, },
      { ..h, advertising_router: 1L, },
      { ..h, ls_type: @lsa.LsaType::AsExternal, },
    ] {
    assert_true(compare_recency(other, h) is DifferentIdentity)
  }
  assert_true(
    routing_content_changed(original, {
      ..original,
      header: { ..h, options: 0, },
    }),
  )
  assert_true(
    routing_content_changed(original, {
      ..original,
      header: { ..h, length: 28, },
    }),
  )
  assert_eq(age_lsa(1, 0x7fffffff), MAX_AGE)
  let field = try {
    let _ = age_lsa(0, -1)
    ""
  } catch {
    error => error.field_name()
  }
  assert_eq(field, "lsa.ls_age")
}
