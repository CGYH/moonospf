///|
fn external_json(metric : Int32, extra : String) -> String {
  let result =
    $|{"type":"as_external","lsid":"198.51.100.0","adv":"5.5.5.5","mask":"255.255.255.0","metric":\{metric},"forwarding_address":"0.0.0.0"\{extra}}
  result
}

///|
fn snapshot_area(
  id : Int32,
  externals : Array[String],
  lsas~ : String = "",
) -> String {
  let entries = externals.join(",")
  let result =
    $|{"area_id":"0.0.0.\{id}","lsas":[\{lsas}],"externals":[\{entries}],"ranges":[]}
  result
}

///|
fn snapshot(areas : Array[String]) -> String {
  let entries = areas.join(",")
  let result =
    $|{"root":"1.1.1.1","rfc1583_compatible":false,"areas":[\{entries}]}
  result
}

///|
test "Type 5 ties reject conflicting routing content and identify both positions" {
  let a = external_json(8, "")
  for
    b in [
      external_json(60, ""),
      external_json(8, ",\"options\":0"),
      external_json(8, ",\"external_route_tag\":4294967295"),
      external_json(8, ",\"e\":true"),
      external_json(9, ",\"age\":901"),
      a.replace(old="255.255.255.0", new="255.255.0.0"),
      a.replace(old="0.0.0.0", new="192.0.2.9"),
    ] {
    for pair in [[a, b], [b, a]] {
      guard parse_multarea_fixture(snapshot([snapshot_area(1, pair)]))
        is Err(message) else {
        fail("conflict accepted")
      }
      assert_true(message.contains("areas[0].externals[0]"))
      assert_true(message.contains("areas[0].externals[1]"))
      guard parse_multarea_fixture(
          snapshot([snapshot_area(1, [pair[0]]), snapshot_area(0, [pair[1]])]),
        )
        is Err(cross) else {
        fail("cross-area conflict accepted")
      }
      assert_true(cross.contains("areas[0].externals[0]"))
      assert_true(cross.contains("areas[1].externals[0]"))
    }
  }
}

///|
test "nontransitive age ties must be checked even behind a newer instance" {
  let young = external_json(8, ",\"age\":0")
  let middle = external_json(8, ",\"age\":900")
  let old = external_json(9, ",\"age\":1800")
  let newer = external_json(10, ",\"seq\":\"2147483650\"")
  for
    entries in [
      [young, middle, old],
      [newer, young, old, middle],
      [old, middle, young],
    ] {
    assert_true(
      parse_multarea_fixture(snapshot([snapshot_area(1, entries)])) is Err(_),
    )
  }
}

///|
test "AS-wide copies, distinct identities, newer instances and MaxAge remain valid" {
  let a = external_json(8, "")
  for
    b in [
      a,
      external_json(60, ",\"age\":902"),
      external_json(60, ",\"age\":3600"),
      external_json(60, ",\"seq\":\"2147483650\""),
      external_json(60, "").replace(old="5.5.5.5", new="6.6.6.6"),
    ] {
    let input = snapshot([snapshot_area(0, [a, b]), snapshot_area(1, [a])])
    guard parse_multarea_fixture(input) is Ok((areas, root, compat)) else {
      fail("legal copies rejected")
    }
    assert_eq(root, 0x01010101L)
    assert_false(compat)
    assert_eq(areas[0].externals.length(), 2)
    assert_eq(areas[1].externals.length(), 1)
  }
}

///|
test "ambiguous network vertices are rejected per area and retired DRs are ignored" {
  let a =
    #|{"type":"network","lsid":"192.0.2.1","adv":"1.1.1.1","mask":"255.255.255.0","attached":["1.1.1.1","2.2.2.2"],"age":10}
  let b = a.replace(old="\"adv\":\"1.1.1.1\"", new="\"adv\":\"2.2.2.2\"")
  let both = a + "," + b
  assert_true(
    parse_multarea_fixture(snapshot([snapshot_area(1, [], lsas=both)]))
    is Err(_),
  )
  assert_true(
    parse_multarea_fixture(
      snapshot([snapshot_area(1, [], lsas=a), snapshot_area(2, [], lsas=b)]),
    )
    is Ok(_),
  )
  let json =
    $|{"root":"1.1.1.1","lsas":[\{both}]}
  assert_true(parse_spf_fixture(json) is Err(_))
  assert_true(
    parse_spf_fixture(json.replace(old=":10}", new=":3600}")) is Ok(_),
  )
}

///|
test "topology inputs reject repeated keys and fractional values rounded to integers" {
  let a = external_json(8, "")
  for
    field in [
      "8,\"metric\":9", "1.00000000000000001", "-1e-800", "1e-99999999999999999",
      "2.5", "16777215.0000000001",
    ] {
    let entry = a.replace(old=":8,", new=":" + field + ",")
    assert_true(
      parse_multarea_fixture(snapshot([snapshot_area(0, [entry])])) is Err(_),
    )
  }
  for field in ["0.0", "-0.00", "1.0e+2", "1200e-2", "1.6777215e7"] {
    let entry = a.replace(old=":8,", new=":" + field + ",")
    assert_true(
      parse_multarea_fixture(snapshot([snapshot_area(0, [entry])])) is Ok(_),
    )
  }
  assert_true(
    parse_spf_fixture("{\"root\":\"1.1.1.1\",\"root\":\"2.2.2.2\",\"lsas\":[]}")
    is Err(_),
  )
}

///|
test "network snapshots need a unique list containing the DR and at least one peer" {
  let input =
    #|{"root":"1.1.1.1","lsas":[{"type":"network","lsid":"10.0.1.1","adv":"1.1.1.1","mask":"255.255.255.0","attached":[]}]}
  for
    values in [
      "", "1", "\"x\"", "\"1.1.1.1\"", "\"2.2.2.2\",\"3.3.3.3\"", "\"1.1.1.1\",\"2.2.2.2\",\"2.2.2.2\"",
    ] {
    let text = input.replace(old="[]", new="[" + values + "]")
    guard parse_spf_fixture(text) is Err(message) else {
      fail("invalid membership")
    }
    assert_true(message.contains("lsas[0]"))
    assert_true(message.contains("attached"))
  }
}

///|
test "area range prefixes are canonical, unique per area and explicitly active or inactive" {
  let base = snapshot([snapshot_area(0, [])])
  let valid =
    #|{"prefix":"10.0.0.0","mask":"255.0.0.0","active":true}
  let off = valid.replace(old="true", new="false")
  for entry in [valid, off] {
    assert_true(
      parse_multarea_fixture(
        base.replace(old="\"ranges\":[]", new="\"ranges\":[" + entry + "]"),
      )
      is Ok(_),
    )
  }
  for
    entry in [
      "false",
      "{}",
      valid.replace(old="10.0.0.0", new="10.0.0.1"),
      valid.replace(old="true", new="1"),
      valid.replace(old=",\"active\":true", new=""),
      valid + "," + off,
    ] {
    let text = base.replace(
      old="\"ranges\":[]",
      new="\"ranges\":[" + entry + "]",
    )
    guard parse_multarea_fixture(text) is Err(message) else {
      fail("invalid range")
    }
    assert_true(message.contains("areas[0].ranges["))
  }
}

///|
test "nested format errors are local to the array that owns the field" {
  let a = external_json(10, "")
  for
    entry in [
      "null",
      "{}",
      "{\"type\":\"bad\"}",
      a.replace(old="0.0.0.0", new="x"),
      external_json(10, ",\"e\":0"),
      external_json(10, ",\"external_route_tag\":4294967296"),
    ] {
    guard parse_multarea_fixture(snapshot([snapshot_area(0, [a, entry])]))
      is Err(message) else {
      fail("invalid external")
    }
    assert_true(message.contains("areas[0].externals[1]"))
  }
  let router =
    #|{"type":"router","lsid":"1.1.1.1","adv":"1.1.1.1","links":[LINK]}
  for
    link in [
      "0", "{}", "{\"kind\":\"bad\"}", "{\"kind\":\"stub_network\",\"id\":\"1.1.1.1\",\"data\":\"255.0.255.0\",\"metric\":0}",
    ] {
    let input = snapshot([
      snapshot_area(0, [], lsas=router.replace(old="LINK", new=link)),
    ])
    guard parse_multarea_fixture(input) is Err(message) else {
      fail("invalid link")
    }
    assert_true(message.contains("areas[0].lsas[0].links[0]"))
  }
}
