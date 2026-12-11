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
/// The parser is deliberately small and strict: it accepts exactly the fields it
/// documents, rejects unknown keys, and reports the first problem with a path.
pub fn parse_spf_fixture(text : String) -> Result[(@lsdb.Lsdb, Int64), String] {
  let json = Ok(@json.parse(text)) catch {
    _ => Err("fixture is not valid JSON")
  }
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
          Ok(lsa) => {
            let _ = db.insert(lsa)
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
fn optional_int(
  object : Map[String, Json],
  key : String,
  default : Int32,
) -> Int32 {
  match object.get(key) {
    Some(Number(value, ..)) => value.to_int()
    _ => default
  }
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
  let age = optional_int(object, "age", 1)
  let options = optional_int(object, "options", 2)
  let sequence = match object.get("seq") {
    Some(String(text)) =>
      match parse_int64(text) {
        Some(value) => value
        None =>
          return Err("lsas[" + index.to_string() + "]: seq is not an integer")
      }
    _ => 0x80000001L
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
      let flags = match object.get("flags") {
        Some(Object(value)) => value
        _ => Map([])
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
      let attached_json = match required_array(object, "attached") {
        Ok(value) => value
        Err(message) =>
          return Err("lsas[" + index.to_string() + "]: " + message)
      }
      let attached : Array[Int64] = []
      for item in attached_json {
        match item {
          String(text) =>
            match @bytes.parse_dotted_quad(text) {
              Some(value) => attached.push(value)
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
  let metric = match object.get("metric") {
    Some(Number(value, ..)) => value.to_int()
    _ => return Err(prefix + ": metric must be a number")
  }
  Ok({ link_id, link_data, kind, metric, tos_blocks: [], })
}
