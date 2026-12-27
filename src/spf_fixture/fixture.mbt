///|
/// Parses the SPF fixture JSON format:
///
/// {
///   "root": "1.1.1.1",
///   "lsas": [
///     {"type":"router","lsid":"1.1.1.1","adv":"1.1.1.1","seq":"2147483649",
///      "age":1,"options":2,"flags":{"v":false,"e":false,"b":false},
///      "links":[{"kind":"point_to_point","id":"2.2.2.2","data":"10.0.0.1","metric":10}]},
///     {"type":"network","lsid":"10.0.1.1","adv":"2.2.2.2","mask":"255.255.255.0",
///      "attached":["2.2.2.2","3.3.3.3"]}
///   ]
/// }
///
/// Additional metadata (such as case_id and expect) is ignored. Fields used
/// by the computation are checked before converting numbers to integers.
pub fn parse_spf_fixture(text : String) -> Result[(@lsdb.Lsdb, Int64), String] {
  let json = snapshot_json(text)
  match json {
    Err(message) => Err(message)
    Ok(value) => {
      let object = match value {
        Object(fields) => fields
        _ => return Err("fixture root must be an object")
      }
      let root_text = match required_string(object, "root") {
        Ok(value) => value
        Err(message) => return Err(message)
      }
      let root = match @bytes.parse_dotted_quad(root_text) {
        Some(value) => value
        None => return Err("root is not a dotted quad")
      }
      let lsa_values = match required_array(object, "lsas") {
        Ok(value) => value
        Err(message) => return Err(message)
      }
      let db = @lsdb.Lsdb::new()
      for index in 0..<lsa_values.length() {
        match lsa_from_json(lsa_values[index], index) {
          Ok(lsa) =>
            if insert_snapshot(db, lsa, index) is Some(message) {
              return Err(message)
            }
          Err(message) => return Err(message)
        }
      }
      Ok((db, root))
    }
  }
}

///|
fn required_string(
  object : Map[String, Json],
  key : String,
) -> Result[String, String] {
  match object.get(key) {
    Some(String(value)) => Ok(value)
    Some(_) => Err("field '" + key + "' must be a string")
    None => Err("missing field '" + key + "'")
  }
}

///|
/// All supported numeric fields are at most 32 bits. Check the range before
/// conversion so NaN, infinity and values above the field width cannot wrap.
fn integer_field(
  object : Map[String, Json],
  key : String,
  maximum : Int64,
  default : Int64?,
) -> Result[Int64, String] {
  match object.get(key) {
    Some(Number(value, repr~)) =>
      if value >= 0.0 &&
        value <= maximum.to_double() &&
        value.to_int64().to_double() == value &&
        @number.exact_integer(repr) {
        Ok(value.to_int64())
      } else {
        Err(key + " must be an integer in 0.." + maximum.to_string())
      }
    None =>
      match default {
        Some(value) => Ok(value)
        None => Err("missing " + key)
      }
    _ => Err(key + " must be a number")
  }
}

///|
fn header_fields(
  object : Map[String, Json],
) -> Result[(Int32, Int32, Int64), String] {
  let age = match integer_field(object, "age", 3600L, Some(1L)) {
    Ok(n) => n.to_int()
    Err(message) => return Err(message)
  }
  let options = match integer_field(object, "options", 255L, Some(2L)) {
    Ok(n) => n.to_int()
    Err(message) => return Err(message)
  }
  let seq = match object.get("seq") {
    None => @lsdb.INITIAL_SEQUENCE
    Some(String(text)) =>
      match parse_int64(text) {
        Some(n) => n
        None => return Err("seq must be an unsigned 32-bit decimal string")
      }
    _ => return Err("seq must be a string")
  }
  @lsdb.validate_sequence(seq) catch {
    error => return Err(error.message())
  }
  Ok((age, options, seq))
}

///|
fn valid_mask(mask : Int64) -> Bool {
  let host = 0xffffffffL - mask
  (host & (host + 1L)) == 0
}

///|
fn required_array(
  object : Map[String, Json],
  key : String,
) -> Result[Array[Json], String] {
  match object.get(key) {
    Some(Array(values)) => Ok(values)
    Some(_) => Err("field '" + key + "' must be an array")
    None => Err("missing field '" + key + "'")
  }
}

///|
fn lsa_from_json(value : Json, index : Int32) -> Result[@lsa.Lsa, String] {
  let object = match value {
    Object(fields) => fields
    _ => return Err("lsas[" + index.to_string() + "] must be an object")
  }
  let type_name = match required_string(object, "type") {
    Ok(value) => value
    Err(message) => return Err("lsas[" + index.to_string() + "]: " + message)
  }
  let lsid = match id_field(object, "lsid") {
    Ok(value) => value
    Err(message) => return Err("lsas[" + index.to_string() + "]: " + message)
  }
  let adv = match id_field(object, "adv") {
    Ok(value) => value
    Err(message) => return Err("lsas[" + index.to_string() + "]: " + message)
  }
  let prefix = "lsas[" + index.to_string() + "]"
  let (age, options, sequence) = match header_fields(object) {
    Ok(values) => values
    Err(message) => return Err(prefix + ": " + message)
  }
  let header = @lsa.LsaHeader::{
    ls_age: age,
    options,
    ls_type: @lsa.LsaType::from_code(type_code(type_name)),
    link_state_id: lsid,
    advertising_router: adv,
    sequence,
    checksum: 0,
    length: 20,
  }
  match type_name {
    "router" => {
      if lsid != adv {
        return Err(prefix + ": router lsid must equal adv")
      }
      let flags = match object.get("flags") {
        Some(Object(value)) => value
        None => Map([])
        _ => return Err(prefix + ": flags must be an object")
      }
      for key in ["v", "b", "e"] {
        if !valid_flag(flags, key) {
          return Err(prefix + ": flags." + key + " must be boolean")
        }
      }
      let links_json = match required_array(object, "links") {
        Ok(value) => value
        Err(message) =>
          return Err("lsas[" + index.to_string() + "]: " + message)
      }
      let links : Array[@lsa.RouterLink] = []
      for link_index in 0..<links_json.length() {
        match router_link_from_json(links_json[link_index], index, link_index) {
          Ok(link) => links.push(link)
          Err(message) => return Err(message)
        }
      }
      Ok({
        header,
        body: @lsa.LsaBody::Router({
          v_bit: flag(flags, "v"),
          e_bit: flag(flags, "e"),
          b_bit: flag(flags, "b"),
          links,
        }),
      })
    }
    "network" => {
      let mask = match id_field(object, "mask") {
        Ok(value) => value
        Err(message) =>
          return Err("lsas[" + index.to_string() + "]: " + message)
      }
      if !valid_mask(mask) {
        return Err(prefix + ": invalid network mask")
      }
      let attached_json = match required_array(object, "attached") {
        Ok(value) => value
        Err(message) =>
          return Err("lsas[" + index.to_string() + "]: " + message)
      }
      let attached : Array[Int64] = []
      let members : Map[Int64, Bool] = Map([])
      for i, item in attached_json {
        match item {
          String(text) =>
            match @bytes.parse_dotted_quad(text) {
              Some(value) => {
                if members.contains(value) {
                  return Err(prefix + ".attached[\{i}]: duplicate router")
                }
                members[value] = true
                attached.push(value)
              }
              None =>
                return Err(
                  "lsas[" +
                  index.to_string() +
                  "]: attached router is not a dotted quad",
                )
            }
          _ =>
            return Err(
              "lsas[" +
              index.to_string() +
              "]: attached routers must be strings",
            )
        }
      }
      if !members.contains(adv) || attached.length() < 2 {
        return Err(
          prefix + ": attached must include the designated router and a peer",
        )
      }
      Ok({
        header,
        body: @lsa.LsaBody::Network({
          network_mask: mask,
          attached_routers: attached,
        }),
      })
    }
    _ =>
      Err(
        "lsas[" +
        index.to_string() +
        "]: unsupported type '" +
        type_name +
        "' (fixtures are router and network LSAs only)",
      )
  }
}

///|
fn type_code(name : String) -> Int32 {
  match name {
    "router" => 1
    "network" => 2
    _ => 0
  }
}

///|
fn valid_flag(object : Map[String, Json], key : String) -> Bool {
  match object.get(key) {
    None | Some(True) | Some(False) => true
    _ => false
  }
}

///|
fn flag(object : Map[String, Json], key : String) -> Bool {
  match object.get(key) {
    Some(True) => true
    Some(False) => false
    Some(_) => false
    _ => false
  }
}

///|
fn id_field(object : Map[String, Json], key : String) -> Result[Int64, String] {
  match required_string(object, key) {
    Err(message) => Err(message)
    Ok(text) =>
      match @bytes.parse_dotted_quad(text) {
        Some(value) => Ok(value)
        None => Err("'" + key + "' is not a dotted quad")
      }
  }
}

///|
fn parse_int64(text : String) -> Int64? {
  if text.length() == 0 {
    return None
  }
  let mut value = 0L
  for ch in text {
    let code = ch.to_int()
    if code < 48 || code > 57 {
      return None
    }
    value = value * 10L + (code - 48).to_int64()
    if value > 0xffffffffL {
      return None
    }
  }
  Some(value)
}

///|
fn router_link_from_json(
  value : Json,
  lsa_index : Int32,
  link_index : Int32,
) -> Result[@lsa.RouterLink, String] {
  let prefix = "lsas[" +
    lsa_index.to_string() +
    "].links[" +
    link_index.to_string() +
    "]"
  let object = match value {
    Object(fields) => fields
    _ => return Err(prefix + " must be an object")
  }
  let kind_text = match required_string(object, "kind") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let kind = match kind_text {
    "point_to_point" => @lsa.RouterLinkKind::PointToPoint
    "transit_network" => @lsa.RouterLinkKind::TransitNetwork
    "stub_network" => @lsa.RouterLinkKind::StubNetwork
    "virtual_link" => @lsa.RouterLinkKind::VirtualLink
    _ => return Err(prefix + ": unknown link kind '" + kind_text + "'")
  }
  let link_id = match id_field(object, "id") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let link_data = match id_field(object, "data") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  if kind == StubNetwork && !valid_mask(link_data) {
    return Err(prefix + ": invalid stub mask")
  }
  let metric = match integer_field(object, "metric", 65535L, None) {
    Ok(n) => n.to_int()
    Err(message) => return Err(prefix + ": " + message)
  }
  if metric == 0 && kind != StubNetwork {
    return Err(prefix + ": transit link cost must be positive")
  }
  Ok({ link_id, link_data, kind, metric, tos_blocks: [], })
}

///|
fn snapshot_json(text : String) -> Result[Json, String] {
  Ok(@json.parse(text, reject_duplicate_keys=true, preserve_number_repr=true)) catch {
    error => Err("invalid fixture JSON: " + error.to_string())
  }
}

///|
/// An SPF vertex for a transit network is indexed by LSID alone (§16.1,
/// footnote 14). A retired DR's MaxAge record is not a second active vertex.
fn insert_snapshot(db : @lsdb.Lsdb, lsa : @lsa.Lsa, index : Int32) -> String? {
  let prefix = "lsas[\{index}]: "
  if lsa.header.ls_type == Network && @lsdb.lsa_usable(lsa) {
    for prior in db.entries {
      if prior.header.ls_type == Network &&
        @lsdb.lsa_usable(prior) &&
        prior.header.link_state_id == lsa.header.link_state_id &&
        prior.header.advertising_router != lsa.header.advertising_router {
        return Some(prefix + "conflicting active network LSID")
      }
    }
  }
  if db.insert(lsa) {
    Some(prefix + "duplicate LSA identity in snapshot")
  } else {
    None
  }
}
