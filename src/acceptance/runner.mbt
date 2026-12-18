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
  if cases.is_empty() {
    cases.push(case_result("fixtures", "parse", Fail("no input fixtures")))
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
      cases.push(case_result(name, "parse", Fail(message)))
      return
    }
    Some(value) => {
      let entries = match value {
        @json.Json::Object(_) => [value]
        @json.Json::Array(values) => values
        _ => []
      }
      if entries.length() == 0 {
        cases.push(
          case_result(
            name,
            "parse",
            Fail("expected an object or nonempty array"),
          ),
        )
      }
      for entry in entries {
        evaluate_case(entry, cases)
      }
    }
  }
}

///|
fn case_result(
  case_id : String,
  category : String,
  status : CaseStatus,
) -> CaseResult {
  let detail = match status {
    Fail(message) | NotApplicable(message) | OutOfScope(message) => message
    Pass => ""
  }
  { case_id, category, status, detail, }
}

///|
fn evaluate_case(value : Json, cases : Array[CaseResult]) -> Unit {
  let object = match value {
    Object(fields) => fields
    _ => {
      cases.push(case_result("?", "parse", Fail("case must be an object")))
      return
    }
  }
  let id = match object.get("case_id") {
    Some(String(text)) => text
    _ => ""
  }
  let category = match object.get("category") {
    Some(String(text)) => text
    _ => ""
  }
  let status = if id.trim().is_empty() || category.trim().is_empty() {
    Fail("case_id and category must be nonempty strings")
  } else if cases.any(fn(previous) { previous.case_id == id }) {
    Fail("duplicate case_id")
  } else {
    dispatch_case(object, category)
  }
  cases.push(case_result(id, category, status))
}

///|
fn dispatch_case(object : Map[String, Json], category : String) -> CaseStatus {
  match object.get("status") {
    Some(String("out_of_scope")) =>
      match object.get("out_of_scope_reason") {
        Some(String(reason)) if !reason.trim().is_empty() => OutOfScope(reason)
        _ => Fail("missing out_of_scope_reason")
      }
    Some(String("na")) =>
      match object.get("na_reason") {
        Some(String(reason)) if !reason.trim().is_empty() =>
          NotApplicable(reason)
        _ => Fail("missing na_reason")
      }
    Some(_) => Fail("unsupported status")
    None =>
      match object.get("kind") {
        Some(String("options")) => run_options_case(object)
        Some(String("lsdb_recency")) => run_lsdb_case(object)
        Some(String("authentication")) => run_authentication_case(object)
        Some(String("multarea")) => run_multarea_case(object)
        Some(_) => Fail("unsupported kind")
        None =>
          if category == "spf" {
            run_spf_case(object)
          } else {
            run_case(object, category)
          }
      }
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
        _ => return Fail("expect.ok must be boolean")
      }
    _ => return Fail("missing expect")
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
      } else {
        let reencoded = @packet.encode_packet(packet) catch {
          error => return Fail("re-encode failed: " + error.code())
        }
        if reencoded == bytes {
          Pass
        } else {
          Fail("re-encoded bytes differ from the fixture")
        }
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
  if expected == error.code() {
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
  for index in 0..<expected.length() {
    let entry = match expected[index] {
      Object(fields) => fields
      _ => return Fail("expect.routes entry must be an object")
    }
    let route = result.routes[index]
    for
      pair in [
        ("destination_kind", route.destination_kind.name()),
        ("destination", @bytes.dotted_quad(route.destination_id)),
        ("mask", @bytes.dotted_quad(route.mask)),
      ] {
      match entry.get(pair.0) {
        Some(String(value)) if value == pair.1 => ()
        _ =>
          return Fail(
            "route[" +
            index.to_string() +
            "] " +
            pair.0 +
            " differs or is missing",
          )
      }
    }
    match entry.get("cost") {
      Some(Number(n, ..)) if n == route.cost.to_double() => ()
      _ =>
        return Fail(
          "route[" + index.to_string() + "] cost differs or is missing",
        )
    }
    let status = check_paths(entry, route.paths(), index)
    if status is Fail(_) {
      return status
    }
  }
  Pass
}

///|
/// Validate a path against its own route, never by indexing route zero with
/// a flattened path count. Compare the entire tuple, including area and peer.
fn check_paths(
  entry : Map[String, Json],
  paths : Array[@spf.RoutePath],
  index : Int32,
) -> CaseStatus {
  let prefix = "route[" + index.to_string() + "].paths"
  let expected = match entry.get("paths") {
    Some(Array(values)) => values
    _ => return Fail(prefix + " must be an array")
  }
  if expected.length() != paths.length() {
    return Fail(prefix + " count differs")
  }
  for i in 0..<paths.length() {
    let fields = match expected[i] {
      Object(values) => values
      _ => return Fail(prefix + " entry must be an object")
    }
    let path = paths[i]
    for
      pair in [
        ("interface", path.next_hop.interface),
        ("next_router", path.next_hop.next_router),
        ("advertising_router", path.advertising_router),
        ("area_id", path.area_id),
      ] {
      let actual = @bytes.dotted_quad(pair.1)
      match fields.get(pair.0) {
        Some(String(value)) if value == actual => ()
        _ =>
          return Fail(
            prefix +
            "[" +
            i.to_string() +
            "]." +
            pair.0 +
            " differs or is missing, got " +
            actual,
          )
      }
    }
  }
  Pass
}
