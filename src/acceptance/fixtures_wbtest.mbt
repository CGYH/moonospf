///|
/// The root owns a single stub, so neither Dijkstra nor external resolution
/// is needed to derive the expected cost, mask and path.
fn stub_case(multi : Bool) -> String {
  let router =
    #|{"type":"router","lsid":"192.0.2.9","adv":"192.0.2.9",
    #| "links":[{"kind":"stub_network","id":"10.32.0.0","data":"255.255.0.0","metric":13}]}
  let topology = if multi {
    (
      $|"kind":"multarea","rfc1583_compatible":false,
      $|"areas":[{"area_id":"0.0.0.0","ranges":[],"lsas":[\{router}],"externals":[]}]
    )
  } else {
    (
      $|"lsas":[\{router}]
    )
  }
  let category = if multi { "multarea" } else { "spf" }
  let value =
    $|{"case_id":"local-stub","category":"\{category}","root":"192.0.2.9",\{topology},
    $|"expect":{"routes":[{"destination_kind":"network","destination":"10.32.0.0",
    $|"mask":"255.255.0.0","path_type":"intra_area","cost":13,"type2_cost":0,
    $|"area_id":"0.0.0.0","path_count":1,"paths":[{"interface":"0.0.0.0",
    $|"next_router":"0.0.0.0","advertising_router":"192.0.2.9","area_id":"0.0.0.0"}]}]}}
  value
}

///|
fn check_rejection(text : String, reason : String) -> Unit raise {
  let report = run_all_files([("case.json", text)])
  assert_eq(report.pass, 0)
  assert_eq(report.fail, 1)
  let detail = report.cases[0].detail
  if !detail.contains(reason) {
    fail("expected " + reason + " in " + detail)
  }
}

///|
test "single-area and multi-area acceptance reject changed expected routes" {
  for multi in [false, true] {
    let text = stub_case(multi)
    assert_eq(run_all_files([("stub.json", text)]).pass, 1)
    for
      (old, new, field) in [
        ("\"network\"", "\"router\"", "destination_kind"),
        (
          "\"destination\":\"10.32.0.0\"", "\"destination\":\"10.0.0.0\"", "destination",
        ),
        ("\"mask\":\"255.255.0.0\"", "\"mask\":\"0.0.0.0\"", "mask"),
        ("\"cost\":13", "\"cost\":12", "cost"),
        ("\"cost\":13", "\"cost\":13.0000000000000001", "cost"),
        ("\"metric\":13", "\"metric\":13.0000000000000001", "metric"),
        ("\"paths\"", "\"ignored\"", "paths"),
        ("\"routes\"", "\"hidden\"", "routes"),
        ("\"expect\"", "\"ignored\"", "expect"),
        ("\"root\":\"192.0.2.9\"", "\"root\":\"192.0.2.1\"", "failed"),
      ] {
      check_rejection(text.replace(old~, new~), field)
    }
  }
}

///|
test "multi-area expectations require each field, correct type and exact value" {
  let text = stub_case(true)
  for
    (key, value, other) in [
      ("destination_kind", "\"network\"", "\"router\""),
      ("destination", "\"10.32.0.0\"", "\"0.0.0.0\""),
      ("mask", "\"255.255.0.0\"", "\"0.0.0.0\""),
      ("path_type", "\"intra_area\"", "\"inter_area\""),
      ("cost", "13", "17"),
      ("type2_cost", "0", "2"),
      ("area_id", "\"0.0.0.0\"", "\"0.0.0.1\""),
      ("path_count", "1", "2"),
    ] {
    let name = "\"" + key + "\":"
    // Only mutate the expected output. The topology uses some of the same fields.
    let parts = text.split("\"expect\":").collect()
    for replacement in [other, "null"] {
      let changed = parts[1]
        .to_owned()
        .replace(old=name + value, new=name + replacement)
      check_rejection(parts[0].to_owned() + "\"expect\":" + changed, key)
    }
  }
}

///|
test "runner preserves case exclusions and rejects duplicate JSON keys" {
  let group =
    #|[{"case_id":"n","category":"scope","status":"na","na_reason":"needs session"},
    #| {"case_id":"o","category":"scope","status":"out_of_scope","out_of_scope_reason":"extension"}]
  let report = run_all_files([("group.json", group)])
  assert_eq(report.total, 2)
  assert_eq(report.na, 1)
  assert_eq(report.out_of_scope, 1)
  assert_eq(report.pass + report.fail, 0)
  assert_true(report_json(report).contains("\"scope\":2"))
  check_rejection(
    group.replace(
      old="\"status\":\"na\"",
      new="\"status\":null,\"status\":\"na\"",
    ),
    "invalid JSON",
  )
  check_rejection("[]", "nonempty")
  check_rejection("[false]", "object")
  check_rejection("{}", "case_id")
}

///|
test "negative packet fixtures must identify the exact failure and carry hex" {
  let negative =
    #|{"case_id":"partial","category":"truncation","input":{"encoding":"hex","value":"0201002c"},
    #| "expect":{"ok":false,"error":{"code":"truncated"}}}
  assert_eq(run_all_files([("negative.json", negative)]).pass, 1)
  for
    (old, new, reason) in [
      ("truncated", "checksum_mismatch", "truncated"),
      ("\"ok\":false", "\"ok\":true", "decode failed"),
      ("\"ok\":false", "\"ok\":0", "boolean"),
      ("0201002c", "02zz", "valid hex"),
      ("encoding\":\"hex", "encoding\":\"base64", "encoding"),
      ("\"value\"", "\"text\"", "input.value"),
      ("\"input\"", "\"packet\"", "input object"),
      ("\"expect\"", "\"expected\"", "missing expect"),
    ] {
    check_rejection(negative.replace(old~, new~), reason)
  }
  let valid =
    #|{"case_id":"hello","category":"round_trip","input":{"value":"02010034c000020b00000000a19500000000000000000000ffffff0000050250000000140a46000c0a46000bc000020cc000020f"},"expect":{"ok":true}}
  assert_eq(run_all_files([("hello.json", valid)]).pass, 1)
  check_rejection(valid.replace(old="true", new="false"), "decoding succeeded")
}

///|
test "LSDB acceptance checks installation as well as the comparison label" {
  let text =
    #|{"case_id":"db","category":"lsdb","kind":"lsdb_recency","expect":"newer",
    #|"instances":[{"sequence":"2147483649","checksum":4,"age":1},
    #|             {"sequence":"2147483649","checksum":4,"age":3600}]}
  for (age, outcome) in [("3600", "newer"), ("901", "same"), ("902", "older")] {
    let instance = text.replace(old="3600", new=age)
    let changed = instance.replace(old="newer", new=outcome)
    assert_eq(run_all_files([("db.json", changed)]).pass, 1)
    check_rejection(
      changed.replace(old=outcome, new="unknown"),
      "comparison differs",
    )
  }
  for
    (old, new) in [
      ("2147483649", "2147483648"),
      ("2147483649", "4294967296"),
      ("2147483649", "abc"),
      ("2147483649", ""),
      ("\"checksum\":4", "\"checksum\":0"),
      ("\"age\":1", "\"age\":1.000000000000000001"),
    ] {
    check_rejection(text.replace(old~, new~), "first LSA header")
  }
  check_rejection(text.replace(old="3600", new="3601"), "second LSA header")
}

///|
test "authentication cases distinguish field checks, password checks and malformed metadata" {
  let password =
    #|{"case_id":"pw","category":"authentication","kind":"authentication","expected_type":1,
    #|"input":{"value":"0201002cc000020b0000000025b900010123456789abcdefffffff0000050250000000140a46000c0a46000b"},
    #|"password_hex":"0123456789abcdef","expect":"authenticated"}
  let crypto =
    #|{"case_id":"seq","category":"authentication","kind":"authentication","expected_type":2,
    #|"input":{"value":"02010030c000020c00000000000000020000091000001000ffffff0000050250000000140a46000c0a46000bc000020b00000000000000000000000000000000"},
    #|"previous_sequence":4096,"expect":"unverified"}
  assert_eq(run_all_files([("pw", password), ("seq", crypto)]).pass, 2)
  for
    (old, new, reason) in [
      ("\"0123456789abcdef\"", "true", "password_hex"),
      ("\"0123456789abcdef\"", "\"zzz\"", "password_hex"),
      ("\"0123456789abcdef\"", "\"ffffffffffffffff\"", "rejected"),
      ("expected_type\":1", "expected_type\":3", "expected_type"),
    ] {
    check_rejection(password.replace(old~, new~), reason)
  }
  for value in ["-1", "4294967296", "4096.000000000000001"] {
    check_rejection(crypto.replace(old="4096", new=value), "previous_sequence")
  }
  check_rejection(
    crypto.replace(old="unverified", new="authenticated"),
    "unverified",
  )
}

///|
test "packet negatives distinguish errors in different fields of the same class" {
  let wrong =
    #|{"case_id":"mismatch","category":"truncation","input":{"value":"0201002c"},
    #| "expect":{"ok":false,"error":{"code":"truncated","field":"packet.length"}}}
  check_rejection(wrong, "packet.header")
  check_rejection(
    wrong.replace(old="\"packet.length\"", new="false"),
    "expect.error.field",
  )
  let correct = wrong.replace(old="packet.length", new="packet.header")
  assert_eq(run_all_files([("case.json", correct)]).pass, 1)
}

///|
test "option cases must check sanitized origination and exact diagnostic count" {
  let text =
    #|{"case_id":"flags","category":"options","kind":"options","raw":255,"origination":62,"diagnostics":1}
  assert_eq(run_all_files([("case", text)]).pass, 1)
  for
    (old, new, reason) in [
      ("255", "255.0000000000000001", "raw"),
      ("62", "null", "origination"),
      ("62", "255", "unassigned"),
      ("diagnostics\":1", "diagnostics\":-1", "diagnostics"),
      ("diagnostics\":1", "diagnostics\":0", "diagnostic count"),
    ] {
    check_rejection(text.replace(old~, new~), reason)
  }
}
