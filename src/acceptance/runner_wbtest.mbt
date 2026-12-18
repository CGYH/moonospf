///|
test "missing inputs, invalid cases and duplicate IDs fail without hiding later results" {
  assert_eq(run_all_files([]).fail, 1)
  let ok = "{\"case_id\":\"valid\",\"category\":\"options\",\"kind\":\"options\",\"raw\":2,\"origination\":2,\"diagnostics\":0}"
  let bad = "{\"case_id\":\"negative\",\"category\":\"normal\",\"input\":{\"value\":\"01\"},\"expect\":{\"ok\":false}}"
  let report = run_all_files([
    ("broken.json", "["),
    ("group.json", "[" + bad + "," + ok + "]"),
    ("duplicate.json", ok),
  ])
  assert_eq(report.total, 4)
  assert_eq(report.pass, 1)
  assert_eq(report.fail, 3)
  assert_eq(report.cases[2].status.label(), "pass")
  assert_true(report.cases[3].detail.contains("duplicate"))
  assert_true(@json.parse(report_json(report)) is Object(_))
}

///|
test "exclusions require a written reason and failures retain details" {
  let text = "[{\"case_id\":\"n\",\"category\":\"NA\",\"status\":\"na\",\"na_reason\":\" \"},{\"case_id\":\"o\",\"category\":\"out_of_scope\",\"status\":\"out_of_scope\"},{\"case_id\":\"x\",\"category\":\"options\",\"kind\":\"options\",\"raw\":1.5}]"
  let report = run_all_files([("input.json", text)])
  assert_eq(report.fail, 3)
  assert_eq(report.na + report.out_of_scope, 0)
  for item in report.cases {
    assert_false(item.detail.is_empty())
  }
}

///|
test "changing any path field fails with the same path count" {
  let path : @spf.RoutePath = {
    next_hop: { interface: 1, next_router: 2, },
    advertising_router: 3,
    area_id: 4,
  }
  let text = "[{\"interface\":\"0.0.0.1\",\"next_router\":\"0.0.0.2\",\"advertising_router\":\"0.0.0.3\",\"area_id\":\"0.0.0.4\"}]"
  let entry : Map[String, Json] = { "paths": @json.parse(text) }
  assert_true(check_paths(entry, [path], 1) is Pass)
  for old in ["0.0.0.1", "0.0.0.2", "0.0.0.3", "0.0.0.4"] {
    entry["paths"] = @json.parse(text.replace(old~, new="0.0.0.5"))
    assert_true(check_paths(entry, [path], 1) is Fail(_))
    assert_true(check_paths(entry, [], 1) is Fail(_))
  }
}

///|
test "rejecting an authentication case for the wrong reason fails acceptance" {
  let text = "{\"case_id\":\"reason\",\"category\":\"authentication\",\"kind\":\"authentication\",\"expected_type\":0,\"input\":{\"value\":\"0201002cc0a8aa0800000001273a00000000000000000000ffffff00000a020100000028c0a8aa0800000000\"},\"expect\":\"rejected\",\"expect_reason\":\"packet checksum mismatch\"}"
  let valid = run_all_files([("auth.json", text)])
  assert_eq(valid.pass, 1)
  let wrong = text.replace(
    old="packet checksum mismatch",
    new="simple password mismatch",
  )
  let invalid = run_all_files([("auth.json", wrong)])
  assert_eq(invalid.fail, 1)
  assert_true(invalid.cases[0].detail.contains("packet checksum mismatch"))
  let missing = text.replace(old="expect_reason", new="other")
  assert_eq(run_all_files([("auth.json", missing)]).fail, 1)
}
