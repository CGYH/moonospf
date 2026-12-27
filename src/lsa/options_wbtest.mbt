///|
test "A.2 assigned option bits round trip and unassigned bits are diagnosed" {
  for raw in 0..<256 {
    let options = Options::decode(raw)
    assert_eq(options.encode(), raw)
    assert_eq(options.diagnostics().length() > 0, (raw & 0xc1) != 0)
    assert_eq(options.for_origination().encode(), raw & OPTIONS_ASSIGNED_MASK)
  }
  let all = Options::decode(0xff)
  assert_true(all.dc)
  assert_true(all.ea)
  assert_true(all.np)
  assert_true(all.mc)
  assert_true(all.e)
  assert_eq(all.unassigned, 0xc1)
}

///|
test "options decode rejects out of octet values" {
  let outcome = try {
    let _ = Options::decode(256)
    "no_error"
  } catch {
    @bytes.OspfError::InvalidValue(field, _) => field
    _ => "other"
  }
  assert_eq(outcome, "options")
}

///|
test "Hello E mismatch is diagnosed while other assigned bits may differ" {
  let local_options = Options::decode(0x02)
  let peer = Options::decode(0x3c)
  assert_eq(validate_hello_options(local_options, peer), [
    "Hello rejected: E-bit mismatch (9.5)",
  ])
  assert_eq(
    validate_hello_options(local_options, Options::decode(0x3e)).length(),
    0,
  )
}

///|
test "A.2 has no invented invalid assigned bit combination" {
  let options = Options::decode(0x3e)
  assert_eq(options.diagnostics().length(), 0)
}

///|
test "LSA options diagnose E and stub semantics without affecting routing" {
  let external : Lsa = {
    header: {
      ls_age: 0,
      options: 0,
      ls_type: AsExternal,
      link_state_id: 0,
      advertising_router: 0x01010101L,
      sequence: 0x80000001L,
      checksum: 1,
      length: 36,
    },
    body: AsExternal({
      network_mask: 0,
      e_bit: false,
      metric: 1,
      forwarding_address: 0,
      external_route_tag: 0,
      tos_blocks: [],
    }),
  }
  assert_eq(validate_lsa_options(external, false).length(), 1)
  assert_eq(validate_lsa_options(external, true).length(), 1)
}

///|
test "manually supplied unknown bits cannot override assigned options or escape an octet" {
  let base = Options::decode(0x02)
  for raw in [0x02, 0x3e, 0xff, -1, 0x100] {
    let options = { ..base, unassigned: raw, }
    assert_eq(options.encode(), 0x02 | (raw & 0xc1))
    assert_eq(options.for_origination().encode(), 0x02)
  }
}
