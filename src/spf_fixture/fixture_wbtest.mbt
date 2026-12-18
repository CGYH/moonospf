///|
test "snapshot numbers cannot overflow, truncate or silently default" {
  for
    extra in [
      "\"seq\":\"2147483648\"", "\"seq\":\"18446744073709551617\"", "\"seq\":42",
      "\"age\":3601", "\"age\":1.2", "\"age\":-1", "\"options\":256", "\"flags\":{\"b\":1}",
      "\"flags\":false",
    ] {
    let text = "{\"root\":\"1.1.1.1\",\"lsas\":[{\"type\":\"router\",\"lsid\":\"1.1.1.1\",\"adv\":\"1.1.1.1\",\"links\":[]," +
      extra +
      "}]}"
    assert_true(parse_spf_fixture(text) is Err(_))
  }
}

///|
test "link and external metrics use different wire widths" {
  for metric in ["-1", "1.5", "65536", "1e30", "0"] {
    let text = "{\"kind\":\"point_to_point\",\"id\":\"1.1.1.1\",\"data\":\"10.0.0.1\",\"metric\":" +
      metric +
      "}"
    assert_true(router_link_from_json(@json.parse(text), 0, 1) is Err(_))
  }
  for metric in ["-1", "1.5", "16777216", "1e30"] {
    let text = "{\"type\":\"summary_ip\",\"lsid\":\"192.0.2.0\",\"adv\":\"1.1.1.1\",\"mask\":\"255.255.255.0\",\"metric\":" +
      metric +
      "}"
    assert_true(multarea_lsa_from_json(@json.parse(text), 0) is Err(_))
  }
}

///|
test "reject invalid masks and duplicate or empty area snapshots" {
  assert_true(valid_mask(0L))
  assert_true(valid_mask(0xffffffffL))
  assert_false(valid_mask(0xff00ff00L))
  let type4 = @json.parse(
    "{\"type\":\"summary_asbr\",\"lsid\":\"2.2.2.2\",\"adv\":\"1.1.1.1\",\"mask\":\"255.255.255.0\",\"metric\":1}",
  )
  assert_true(multarea_lsa_from_json(type4, 0) is Err(_))
  let area = "{\"area_id\":\"0.0.0.1\",\"lsas\":[],\"ranges\":[],\"externals\":[]}"
  for entries in ["", area + "," + area] {
    let text = "{\"root\":\"1.1.1.1\",\"rfc1583_compatible\":false,\"areas\":[" +
      entries +
      "]}"
    assert_true(parse_multarea_fixture(text) is Err(_))
  }
}

///|
test "a snapshot rejects conflicting router identities" {
  let root = "{\"type\":\"router\",\"lsid\":\"1.1.1.1\",\"adv\":\"1.1.1.1\",\"links\":[]}"
  let mismatch = "{\"type\":\"router\",\"lsid\":\"1.1.1.1\",\"adv\":\"2.2.2.2\",\"links\":[]}"
  for entries in [root + "," + root, mismatch] {
    assert_true(
      parse_spf_fixture("{\"root\":\"1.1.1.1\",\"lsas\":[" + entries + "]}")
      is Err(_),
    )
  }
}
