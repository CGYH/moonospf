///|
fn run_options_case(object : Map[String, Json]) -> CaseStatus {
  let raw = match object.get("raw") {
    Some(Number(value, ..)) if value >= 0.0 &&
      value <= 65535.0 &&
      value.to_int().to_double() == value => value.to_int()
    _ => return Fail("options.raw must be an integer")
  }
  let parsed = @lsa.Options::decode(raw) catch {
    error => return Fail(error.message())
  }
  if parsed.encode() != raw {
    return Fail("Options did not round trip")
  }
  let expected_origination = match object.get("origination") {
    Some(Number(value, ..)) if value >= 0.0 &&
      value <= 65535.0 &&
      value.to_int().to_double() == value => value.to_int()
    _ => return Fail("invalid origination")
  }
  if parsed.for_origination().encode() != expected_origination {
    return Fail("origination did not clear unassigned bits")
  }
  let expected_diagnostics = match object.get("diagnostics") {
    Some(Number(value, ..)) if value >= 0.0 &&
      value <= 65535.0 &&
      value.to_int().to_double() == value => value.to_int()
    _ => return Fail("invalid diagnostics")
  }
  if parsed.diagnostics().length() != expected_diagnostics {
    Fail("Options diagnostic count differs")
  } else {
    Pass
  }
}

///|
fn run_lsdb_case(object : Map[String, Json]) -> CaseStatus {
  let values = match object.get("instances") {
    Some(Array(values)) => values
    _ => return Fail("lsdb_recency.instances must be an array")
  }
  if values.length() != 2 {
    return Fail("lsdb_recency requires two instances")
  }
  let first = match lsa_header_from_acceptance(values[0]) {
    Some(value) => value
    None => return Fail("invalid first LSA header")
  }
  let second = match lsa_header_from_acceptance(values[1]) {
    Some(value) => value
    None => return Fail("invalid second LSA header")
  }
  let expected = match object.get("expect") {
    Some(String(value)) => value
    _ => return Fail("lsdb_recency.expect must be a string")
  }
  let comparison = @lsdb.compare_recency(second, first)
  let label = match comparison {
    @lsdb.LsaRecency::Newer => "newer"
    @lsdb.LsaRecency::Same => "same"
    @lsdb.LsaRecency::Older => "older"
    @lsdb.LsaRecency::DifferentIdentity => "different_identity"
  }
  if label != expected {
    return Fail("recency comparison differs: " + label)
  }
  let db = @lsdb.Lsdb::new()
  let _ = db.install({
    header: first,
    body: @lsa.LsaBody::Unknown(Bytes::make(0, b'\x00')),
  })
  let action = db.install({
    header: second,
    body: @lsa.LsaBody::Unknown(Bytes::make(0, b'\x00')),
  })
  let installed = db
    .lookup(
      second.ls_type.code(),
      second.link_state_id,
      second.advertising_router,
    )
    .unwrap()
  let retained = if label == "newer" { second } else { first }
  if installed.header.sequence != retained.sequence ||
    installed.header.checksum != retained.checksum ||
    installed.header.ls_age != retained.ls_age {
    Fail("installation retained the wrong instance")
  } else if label == "newer" && !(action is @lsdb.InstallAction::ReplacedNewer) {
    Fail("newer LSA was not installed")
  } else if label == "older" && !(action is @lsdb.InstallAction::RejectedOlder) {
    Fail("older LSA was not rejected")
  } else if label == "same" && !(action is @lsdb.InstallAction::IgnoredSame) {
    Fail("identical LSA was not ignored")
  } else {
    Pass
  }
}

///|
fn lsa_header_from_acceptance(value : Json) -> @lsa.LsaHeader? {
  match value {
    Object(fields) => {
      let sequence = match fields.get("sequence") {
        Some(String(text)) => parse_acceptance_u32(text)
        _ => None
      }
      let age = acceptance_int(fields, "age")
      let checksum = acceptance_int(fields, "checksum")
      if age < 0 || age > 3600 || checksum <= 0 || sequence == Some(0x80000000L) {
        return None
      }
      match sequence {
        None => None
        Some(sequence) =>
          Some({
            ls_age: age,
            options: 2,
            ls_type: @lsa.LsaType::Network,
            link_state_id: 0x01010101L,
            advertising_router: 0x02020202L,
            sequence,
            checksum,
            length: 24,
          })
      }
    }
    _ => None
  }
}

///|
fn acceptance_int(fields : Map[String, Json], key : String) -> Int32 {
  match fields.get(key) {
    Some(Number(value, ..)) if value >= 0.0 &&
      value <= 65535.0 &&
      value.to_int().to_double() == value => value.to_int()
    _ => -1
  }
}

///|
fn parse_acceptance_u32(text : String) -> Int64? {
  let mut result = 0L
  if text.length() == 0 {
    return None
  }
  for ch in text {
    let code = ch.to_int()
    if code < 48 || code > 57 {
      return None
    }
    result = result * 10L + (code - 48).to_int64()
    if result > 0xffffffffL {
      return None
    }
  }
  if result > 0xffffffffL {
    None
  } else {
    Some(result)
  }
}

///|
fn run_authentication_case(object : Map[String, Json]) -> CaseStatus {
  let input = match object.get("input") {
    Some(Object(fields)) => fields
    _ => return Fail("authentication.input must be an object")
  }
  let hex = match input.get("value") {
    Some(String(value)) => value
    _ => return Fail("authentication input must be hex")
  }
  let pdu = match @bytes.from_hex(hex) {
    Some(value) => value
    None => return Fail("authentication input is not hex")
  }
  let expected_type = acceptance_int(object, "expected_type")
  if expected_type < 0 || expected_type > 2 {
    return Fail("invalid expected_type")
  }
  let previous = match object.get("previous_sequence") {
    Some(Number(value, ..)) if value >= 0.0 &&
      value <= 4294967295.0 &&
      value.to_int64().to_double() == value => value.to_int64()
    None => 0L
    _ => return Fail("invalid previous_sequence")
  }
  let password = match object.get("password_hex") {
    Some(String(value)) =>
      match @bytes.from_hex(value) {
        Some(bytes) => bytes
        None => return Fail("password_hex is not hex")
      }
    _ => Bytes::make(0, b'\x00')
  }
  let verdict = @packet.verify_offline_authentication(
    pdu, expected_type, password, previous,
  ) catch {
    error => return Fail(error.message())
  }
  let actual = match verdict {
    @packet.AuthVerdict::Authenticated => "authenticated"
    @packet.AuthVerdict::Rejected(_) => "rejected"
    @packet.AuthVerdict::CryptographicUnverified(_) => "unverified"
  }
  let expected = match object.get("expect") {
    Some(String(value)) => value
    _ => return Fail("authentication.expect must be a string")
  }
  if actual != expected {
    return Fail("authentication verdict differs: " + actual)
  }
  // A malformed trailer must not satisfy a case for a decreasing sequence.
  match (verdict, object.get("expect_reason")) {
    (@packet.AuthVerdict::Rejected(reason), Some(String(wanted))) =>
      if reason == wanted {
        Pass
      } else {
        Fail("authentication rejection reason differs: " + reason)
      }
    (@packet.AuthVerdict::Rejected(_), _) =>
      Fail("rejected authentication requires expect_reason")
    (_, None) => Pass
    _ => Fail("expect_reason only applies to rejected authentication")
  }
}
