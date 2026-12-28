///|
/// Parses a multi-area routing-table fixture. Router and network LSAs use the
/// same representation as `parse_spf_fixture`; summary and external LSAs add
/// their typed bodies. The tuple contains the area inputs, root router ID and
/// RFC 1583 compatibility flag, in that order.
pub fn parse_multarea_fixture(
  text : String,
) -> Result[(Array[@spf.AreaInput], Int64, Bool), String] {
  let value = match snapshot_json(text) {
    Ok(value) => value
    Err(message) => return Err(message)
  }
  let object = match value {
    Object(fields) => fields
    _ => return Err("multi-area fixture root must be an object")
  }
  let root_text = match required_string(object, "root") {
    Ok(value) => value
    Err(message) => return Err(message)
  }
  let root = match @bytes.parse_dotted_quad(root_text) {
    Some(value) => value
    None => return Err("root is not a dotted quad")
  }
  let compatible = match object.get("rfc1583_compatible") {
    Some(True) => true
    Some(False) => false
    Some(_) => return Err("field 'rfc1583_compatible' must be a boolean")
    None => return Err("missing field 'rfc1583_compatible'")
  }
  let area_values = match required_array(object, "areas") {
    Ok(value) => value
    Err(message) => return Err(message)
  }
  if area_values.is_empty() {
    return Err("areas must not be empty")
  }
  let areas : Array[@spf.AreaInput] = []
  for area_index in 0..<area_values.length() {
    match multarea_area_from_json(area_values[area_index], area_index) {
      Ok(area) => {
        if areas.any(fn(a) { a.area_id == area.area_id }) {
          return Err("areas[" + area_index.to_string() + "]: duplicate area_id")
        }
        areas.push(area)
      }
      Err(message) => return Err(message)
    }
  }
  if external_conflict(areas) is Some(message) {
    return Err(message)
  }
  Ok((areas, root, compatible))
}

///|
fn multarea_area_from_json(
  value : Json,
  area_index : Int32,
) -> Result[@spf.AreaInput, String] {
  let prefix = "areas[" + area_index.to_string() + "]"
  let object = match value {
    Object(fields) => fields
    _ => return Err(prefix + " must be an object")
  }
  let area_id = match id_field(object, "area_id") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let lsa_values = match required_array(object, "lsas") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let db = @lsdb.Lsdb::new()
  for lsa_index in 0..<lsa_values.length() {
    match multarea_lsa_from_json(lsa_values[lsa_index], lsa_index) {
      Ok(lsa) => {
        if lsa.header.ls_type == AsExternal {
          return Err(prefix + ": put Type 5 in externals")
        }
        if insert_snapshot(db, lsa, lsa_index) is Some(message) {
          return Err(prefix + "." + message)
        }
      }
      Err(message) => return Err(prefix + "." + message)
    }
  }
  let external_values = match required_array(object, "externals") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let externals : Array[@lsa.Lsa] = []
  for external_index in 0..<external_values.length() {
    match
      multarea_lsa_from_json(external_values[external_index], external_index) {
      Ok(lsa) =>
        if lsa.header.ls_type == @lsa.LsaType::AsExternal {
          externals.push(lsa)
        } else {
          return Err(
            prefix +
            ".externals[" +
            external_index.to_string() +
            "] must have type 'as_external'",
          )
        }
      Err(message) =>
        return Err(
          prefix + "." + message.replace(old="lsas[", new="externals["),
        )
    }
  }
  let range_values = match required_array(object, "ranges") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let ranges : Array[@spf.AreaRange] = []
  for range_index in 0..<range_values.length() {
    match multarea_range_from_json(range_values[range_index], range_index) {
      Ok(range) => {
        if ranges.any(fn(r) { r.prefix == range.prefix && r.mask == range.mask }) {
          return Err(prefix + ".ranges[\{range_index}]: duplicate area range")
        }
        ranges.push(range)
      }
      Err(message) => return Err(prefix + "." + message)
    }
  }
  Ok({ area_id, db, externals, ranges, })
}

///|
fn multarea_range_from_json(
  value : Json,
  index : Int32,
) -> Result[@spf.AreaRange, String] {
  let prefix = "ranges[" + index.to_string() + "]"
  let object = match value {
    Object(fields) => fields
    _ => return Err(prefix + " must be an object")
  }
  let range_prefix = match id_field(object, "prefix") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let mask = match id_field(object, "mask") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  if !valid_mask(mask) || (range_prefix & mask) != range_prefix {
    return Err(prefix + ": invalid range prefix/mask")
  }
  let active = match object.get("active") {
    Some(True) => true
    Some(False) => false
    Some(_) => return Err(prefix + ": active must be a boolean")
    None => return Err(prefix + ": missing active")
  }
  Ok({ prefix: range_prefix, mask, active, })
}

///|
fn multarea_lsa_from_json(
  value : Json,
  index : Int32,
) -> Result[@lsa.Lsa, String] {
  let object = match value {
    Object(fields) => fields
    _ => return Err("lsas[" + index.to_string() + "] must be an object")
  }
  let type_name = match required_string(object, "type") {
    Ok(value) => value
    Err(message) => return Err("lsas[" + index.to_string() + "]: " + message)
  }
  match type_name {
    "router" | "network" => lsa_from_json(value, index)
    "summary_ip" | "summary_asbr" | "as_external" =>
      multarea_extended_lsa(object, index, type_name)
    _ =>
      Err(
        "lsas[" + index.to_string() + "]: unsupported type '" + type_name + "'",
      )
  }
}

///|
fn multarea_extended_lsa(
  object : Map[String, Json],
  index : Int32,
  type_name : String,
) -> Result[@lsa.Lsa, String] {
  let prefix = "lsas[" + index.to_string() + "]"
  let lsid = match id_field(object, "lsid") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let adv = match id_field(object, "adv") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  let mask = match id_field(object, "mask") {
    Ok(value) => value
    Err(message) => return Err(prefix + ": " + message)
  }
  if !valid_mask(mask) || (type_name == "summary_asbr" && mask != 0L) {
    return Err(prefix + ": invalid mask for " + type_name)
  }
  let metric = match integer_field(object, "metric", 0xffffffL, None) {
    Ok(n) => n.to_int()
    Err(message) => return Err(prefix + ": " + message)
  }
  let (age, options, sequence) = match header_fields(object) {
    Ok(values) => values
    Err(message) => return Err(prefix + ": " + message)
  }
  let type_code = match type_name {
    "summary_ip" => 3
    "summary_asbr" => 4
    _ => 5
  }
  let header = @lsa.LsaHeader::{
    ls_age: age,
    options,
    ls_type: @lsa.LsaType::from_code(type_code),
    link_state_id: lsid,
    advertising_router: adv,
    sequence,
    checksum: 0,
    length: 20,
  }
  if type_name == "as_external" {
    let forwarding_address = match id_field(object, "forwarding_address") {
      Ok(value) => value
      Err(message) => return Err(prefix + ": " + message)
    }
    if !valid_flag(object, "e") {
      return Err(prefix + ": e must be boolean")
    }
    let external_route_tag = match
      integer_field(object, "external_route_tag", 0xffffffffL, Some(0L)) {
      Ok(value) => value
      Err(message) => return Err(prefix + ": " + message)
    }
    Ok({
      header,
      body: @lsa.LsaBody::AsExternal({
        network_mask: mask,
        e_bit: flag(object, "e"),
        metric,
        forwarding_address,
        external_route_tag,
        tos_blocks: [],
      }),
    })
  } else {
    Ok({
      header,
      body: @lsa.LsaBody::Summary({
        network_mask: mask,
        metric,
        tos_blocks: [],
      }),
    })
  }
}

///|
/// Type 5 identity is AS-wide. Synthetic headers have no wire checksum, so
/// equal recency must not silently select the first of two different bodies.
/// Compare every pair within each identity: Same is not transitive when
/// three ages straddle MaxAgeDiff. Do not collapse copies owned by callers.
fn external_conflict(areas : Array[@spf.AreaInput]) -> String? {
  let seen : Map[String, Array[(@lsa.Lsa, String)]] = Map([])
  for i, area in areas {
    for j, lsa in area.externals {
      let location = "areas[\{i}].externals[\{j}]"
      let key = lsa.header.key()
      match seen.get(key) {
        None => seen[key] = [(lsa, location)]
        Some(copies) => {
          for copy in copies {
            let (other, path) = copy
            if @lsdb.compare_recency(lsa.header, other.header) is Same &&
              @lsdb.routing_content_changed(other, lsa) {
              return Some(
                "\{location}: conflicting Type 5 with \{path} (same recency, \{key})",
              )
            }
          }
          copies.push((lsa, location))
        }
      }
    }
  }
  None
}
