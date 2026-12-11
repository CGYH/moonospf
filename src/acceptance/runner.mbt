///|
/// Case outcomes. `NotApplicable` carries a written reason; `OutOfScope` names
/// the declared scope clause it belongs to. There is deliberately no
/// "uncovered" state: every fixture must land in exactly one of these four.
pub(all) enum CaseStatus {
  Pass
  Fail(String)
  NotApplicable(String)
  OutOfScope(String)
}

///|
pub fn CaseStatus::label(self : CaseStatus) -> String {
  match self {
    Pass => "pass"
    Fail(_) => "fail"
    NotApplicable(_) => "na"
    OutOfScope(_) => "out_of_scope"
  }
}

///|
pub(all) struct CaseResult {
  case_id : String
  category : String
  status : CaseStatus
  detail : String
}

///|
pub(all) struct Report {
  cases : Array[CaseResult]
  pass : Int32
  fail : Int32
  na : Int32
  out_of_scope : Int32
  total : Int32
  by_category : Array[(String, Int32)]
}

///|
/// Evaluates a list of fixture texts. The caller owns file access so that this
/// package stays free of I/O and can run on every backend. Files are expected to
/// already be in sorted order.
pub fn run_all_files(files : Array[(String, String)]) -> Report {
  let cases : Array[CaseResult] = []
  for entry in files {
    run_fixture_file(entry.0, entry.1, cases)
  }
  summarize(cases)
}

///|
fn run_fixture_file(
  name : String,
  text : String,
  cases : Array[CaseResult],
) -> Unit {
  let parsed = Some(@json.parse(text)) catch { _ => None }
  match parsed {
    None => {
      let message = "invalid JSON"
      cases.push({
        case_id: name,
        category: "parse",
        status: Fail(message),
        detail: "",
      })
      return
    }
    Some(value) => {
      let entries = match value {
        @json.Json::Object(_) => [value]
        @json.Json::Array(values) => values
        _ => []
      }
      if entries.length() == 0 {
        cases.push({
          case_id: name,
          category: "parse",
          status: Fail("fixture root must be an object or array"),
          detail: "",
        })
      }
      for entry in entries {
        evaluate_case(entry, cases)
      }
    }
  }
}

///|
fn evaluate_case(value : Json, cases : Array[CaseResult]) -> Unit {
  let object = match value {
    Object(fields) => fields
    _ => {
      cases.push({
        case_id: "?",
        category: "parse",
        status: Fail("case must be an object"),
        detail: "",
      })
      return
    }
  }
  let case_id = match object.get("case_id") {
    Some(String(text)) => text
    _ => "?"
  }
  let category = match object.get("category") {
    Some(String(text)) => text
    _ => "normal"
  }
  if object.get("kind") is Some(String("options")) {
    let status = run_options_case(object)
    cases.push({ case_id, category, status, detail: "", })
    return
  }
  if object.get("kind") is Some(String("lsdb_recency")) {
    let status = run_lsdb_case(object)
    cases.push({ case_id, category, status, detail: "", })
    return
  }
  if object.get("kind") is Some(String("authentication")) {
    let status = run_authentication_case(object)
    let detail = match status {
      Fail(message) => message
      _ => ""
    }
    cases.push({ case_id, category, status, detail, })
    return
  }
  if object.get("kind") is Some(String("multarea")) {
    let status = run_multarea_case(object)
    let detail = match status {
      Fail(message) => message
      _ => ""
    }
    cases.push({ case_id, category, status, detail, })
    return
  }
  // SPF fixtures carry a `root` field instead of packet input; they are
  // evaluated by the SPF branch so that the report also covers Section 16.1.
  if object.get("root") is Some(_) {
    let status = run_spf_case(object)
    let detail = match status {
      Fail(message) => message
      _ => ""
    }
    cases.push({ case_id, category: "spf", status, detail, })
    return
  }
  let status = match object.get("status") {
    Some(String("out_of_scope")) =>
      OutOfScope(reason_of(object, "out_of_scope_reason"))
    Some(String("na")) => NotApplicable(reason_of(object, "na_reason"))
    _ => run_case(object, category)
  }
  let detail = match status {
    Fail(message) => message
    NotApplicable(reason) => reason
    OutOfScope(reason) => reason
    Pass => ""
  }
  cases.push({ case_id, category, status, detail, })
}

///|
fn reason_of(object : Map[String, Json], key : String) -> String {
  match object.get(key) {
    Some(String(text)) => text
    _ => "(missing written reason)"
  }
}

///|
fn run_case(object : Map[String, Json], category : String) -> CaseStatus {
  let input = match object.get("input") {
    Some(@json.Json::Object(fields)) => fields
    _ => return Fail("missing input object")
  }
  let hex = match input.get("value") {
    Some(String(text)) => text
    _ => return Fail("input.value must be a hex string")
  }
  let bytes = match @bytes.from_hex(hex) {
    Some(value) => value
    None => return Fail("input is not valid hex")
  }
  let expect_ok = match object.get("expect") {
    Some(@json.Json::Object(fields)) =>
      match fields.get("ok") {
        Some(True) => true
        Some(False) => false
        Some(_) => true
        _ => true
      }
    _ => true
  }
  let options = if category == "truncation" {
    @lsa.DecodeOptions::lenient()
  } else {
    @lsa.DecodeOptions::strict()
  }
  let decoded = Ok(@packet.decode_packet(bytes, options)) catch {
    error => Err(error)
  }
  match decoded {
    Ok(packet) =>
      if !expect_ok {
        Fail("expected a decode error but decoding succeeded")
      } else if category == "round-trip" || category == "reference" {
        let reencoded = @packet.encode_packet(packet) catch {
          error => return Fail("re-encode failed: " + error.code())
        }
        if @bytes.to_hex(reencoded) == hex {
          Pass
        } else {
          Fail("re-encoded bytes differ from the fixture")
        }
      } else {
        Pass
      }
    Err(error) =>
      if expect_ok {
        Fail("decode failed: " + error.code() + " (" + error.field_name() + ")")
      } else {
        match_expected_error(object, error)
      }
  }
}

///|
fn match_expected_error(
  object : Map[String, Json],
  error : @bytes.OspfError,
) -> CaseStatus {
  let expected = match object.get("expect") {
    Some(@json.Json::Object(fields)) =>
      match fields.get("error") {
        Some(Object(error_fields)) =>
          match error_fields.get("code") {
            Some(String(code)) => code
            _ => ""
          }
        _ => ""
      }
    _ => ""
  }
  if expected == "" || expected == error.code() {
    Pass
  } else {
    Fail("expected error '" + expected + "' but got '" + error.code() + "'")
  }
}

///|
fn summarize(cases : Array[CaseResult]) -> Report {
  let mut pass = 0
  let mut fail = 0
  let mut na = 0
  let mut out_of_scope = 0
  let category_names : Array[String] = []
  let category_counts : Array[Int32] = []
  for case in cases {
    match case.status {
      Pass => pass = pass + 1
      Fail(_) => fail = fail + 1
      NotApplicable(_) => na = na + 1
      OutOfScope(_) => out_of_scope = out_of_scope + 1
    }
    let mut found = false
    for index in 0..<category_names.length() {
      if category_names[index] == case.category {
        category_counts[index] = category_counts[index] + 1
        found = true
      }
    }
    if !found {
      category_names.push(case.category)
      category_counts.push(1)
    }
  }
  let by_category : Array[(String, Int32)] = []
  for index in 0..<category_names.length() {
    by_category.push((category_names[index], category_counts[index]))
  }
  {
    cases,
    pass,
    fail,
    na,
    out_of_scope,
    total: cases.length(),
    by_category: sort_pairs(by_category),
  }
}

///|
fn sort_pairs(values : Array[(String, Int32)]) -> Array[(String, Int32)] {
  let copy : Array[(String, Int32)] = []
  for value in values {
    copy.push(value)
  }
  for i in 1..<copy.length() {
    let mut j = i
    while j > 0 && copy[j - 1].0 > copy[j].0 {
      let tmp = copy[j - 1]
      copy.set(j - 1, copy[j])
      copy.set(j, tmp)
      j = j - 1
    }
  }
  copy
}

///|
/// Deterministic JSON report. Counts are integers; there is no timestamp, no
/// host name and no absolute path.
pub fn report_json(report : Report) -> String {
  let out = StringBuilder()
  out.write_string("{\"schema\":\"moonospf-acceptance/1\",")
  out.write_string("\"counts\":{")
  out.write_string("\"total\":" + report.total.to_string())
  out.write_string(",\"pass\":" + report.pass.to_string())
  out.write_string(",\"fail\":" + report.fail.to_string())
  out.write_string(",\"na\":" + report.na.to_string())
  out.write_string(",\"out_of_scope\":" + report.out_of_scope.to_string())
  out.write_string("},")
  out.write_string("\"by_category\":{")
  for index in 0..<report.by_category.length() {
    if index > 0 {
      out.write_char(',')
    }
    out.write_string(@out_json.json_escape(report.by_category[index].0))
    out.write_char(':')
    out.write_string(report.by_category[index].1.to_string())
  }
  out.write_string("},\"cases\":[")
  for index in 0..<report.cases.length() {
    if index > 0 {
      out.write_char(',')
    }
    let case = report.cases[index]
    out.write_string("{\"case_id\":" + @out_json.json_escape(case.case_id))
    out.write_string(",\"category\":" + @out_json.json_escape(case.category))
    out.write_string(
      ",\"status\":" + @out_json.json_escape(case.status.label()),
    )
    out.write_string(",\"detail\":" + @out_json.json_escape(case.detail))
    out.write_string("}")
  }
  out.write_string("]}")
  out.to_string()
}

///|
/// Evaluates an SPF fixture. The expected values live in the same file under
/// `expect.routes`, so a topology change cannot silently change the verdict.
fn run_spf_case(object : Map[String, Json]) -> CaseStatus {
  let text = json_text(object)
  match @spf_fixture.parse_spf_fixture(text) {
    Err(message) => Fail(message)
    Ok((db, root)) => {
      let result = Ok(@spf.compute_spf(db, root, fn(_r, _p) { 0L })) catch {
        error => Err(error)
      }
      match result {
        Err(error) => Fail("spf failed: " + error.code())
        Ok(value) => check_routes(object, value)
      }
    }
  }
}

///|
/// Re-serialises the parsed fixture object so the SPF parser can consume it
/// without a second JSON implementation in this package.
fn json_text(object : Map[String, Json]) -> String {
  let out = StringBuilder()
  write_json(object, out)
  out.to_string()
}

///|
fn write_json(object : Map[String, Json], out : StringBuilder) -> Unit {
  out.write_char('{')
  let mut first = true
  for key, value in object {
    if !first {
      out.write_char(',')
    }
    first = false
    out.write_string(@out_json.json_escape(key))
    out.write_char(':')
    write_value(value, out)
  }
  out.write_char('}')
}

///|
fn write_value(value : Json, out : StringBuilder) -> Unit {
  match value {
    @json.Json::Null => out.write_string("null")
    @json.Json::True => out.write_string("true")
    @json.Json::False => out.write_string("false")
    @json.Json::String(text) => out.write_string(@out_json.json_escape(text))
    @json.Json::Number(number, repr~) =>
      match repr {
        Some(text) => out.write_string(text)
        None => out.write_string(number.to_string())
      }
    @json.Json::Array(values) => {
      out.write_char('[')
      for index in 0..<values.length() {
        if index > 0 {
          out.write_char(',')
        }
        write_value(values[index], out)
      }
      out.write_char(']')
    }
    @json.Json::Object(fields) => write_json(fields, out)
  }
}

///|
fn check_routes(
  object : Map[String, Json],
  result : @spf.SpfResult,
) -> CaseStatus {
  let expected = match object.get("expect") {
    Some(@json.Json::Object(fields)) =>
      match fields.get("routes") {
        Some(@json.Json::Array(values)) => values
        _ => return Fail("spf fixture has no expect.routes array")
      }
    _ => return Fail("spf fixture has no expect object")
  }
  if expected.length() != result.routes.length() {
    return Fail(
      "expected " +
      expected.length().to_string() +
      " routes, computed " +
      result.routes.length().to_string(),
    )
  }
  let expected_paths = match object.get("expect") {
    Some(@json.Json::Object(fields)) =>
      match fields.get("paths") {
        Some(@json.Json::Array(values)) => values
        _ => []
      }
    _ => []
  }
  if expected_paths.length() > 0 {
    let mut count = 0
    for route in result.routes {
      count = count + route.paths().length()
    }
    if count != expected_paths.length() {
      return Fail("equal-cost path count differs")
    }
    for index in 0..<expected_paths.length() {
      let expected_path = match expected_paths[index] {
        @json.Json::Object(fields) => fields
        _ => return Fail("expect.paths entry must be an object")
      }
      let interface = match expected_path.get("interface") {
        Some(String(text)) => text
        _ => return Fail("expect.paths entry missing interface")
      }
      let advertising_router = match expected_path.get("advertising_router") {
        Some(String(text)) => text
        _ => return Fail("expect.paths entry missing advertising_router")
      }
      let path = result.routes[0].paths()[index]
      if @bytes.dotted_quad(path.next_hop.interface) != interface ||
        @bytes.dotted_quad(path.advertising_router) != advertising_router {
        return Fail("equal-cost path tuple differs")
      }
    }
  }
  for index in 0..<expected.length() {
    let entry = match expected[index] {
      @json.Json::Object(fields) => fields
      _ =>
        return Fail(
          "expect.routes[" + index.to_string() + "] must be an object",
        )
    }
    let destination = match entry.get("destination") {
      Some(@json.Json::String(text)) => text
      _ =>
        return Fail(
          "expect.routes[" + index.to_string() + "] missing destination",
        )
    }
    let cost = match entry.get("cost") {
      Some(@json.Json::Number(value, ..)) => value.to_int()
      _ => return Fail("expect.routes[" + index.to_string() + "] missing cost")
    }
    let computed = @bytes.dotted_quad(result.routes[index].destination_id)
    if computed != destination {
      return Fail(
        "route[" +
        index.to_string() +
        "] destination " +
        computed +
        " != " +
        destination,
      )
    }
    if result.routes[index].cost != cost {
      return Fail(
        "route[" +
        index.to_string() +
        "] cost " +
        result.routes[index].cost.to_string() +
        " != " +
        cost.to_string(),
      )
    }
  }
  Pass
}
