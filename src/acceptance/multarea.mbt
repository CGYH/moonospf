///|
/// Runs one multi-area fixture and checks the complete, ordered routing table.
fn run_multarea_case(object : Map[String, Json]) -> CaseStatus {
  let parsed = @spf_fixture.parse_multarea_fixture(json_text(object))
  match parsed {
    Err(message) => Fail(message)
    Ok((areas, root, compatible)) => {
      let computed = Ok(
        @spf.RouteTable::compute(areas, root, compatible, fn(_r, _p) { 0L }),
      ) catch {
        error => Err(error)
      }
      match computed {
        Err(error) => Fail("multi-area SPF failed: " + error.code())
        Ok(table) => check_multarea_routes(object, table.routes)
      }
    }
  }
}

///|
fn check_multarea_routes(
  object : Map[String, Json],
  routes : Array[@spf.ParsedRoute],
) -> CaseStatus {
  let expected = match object.get("expect") {
    Some(Object(fields)) =>
      match fields.get("routes") {
        Some(Array(values)) => values
        _ => return Fail("multi-area fixture has no expect.routes array")
      }
    _ => return Fail("multi-area fixture has no expect object")
  }
  if expected.length() != routes.length() {
    return Fail(
      "expected " +
      expected.length().to_string() +
      " routes, computed " +
      routes.length().to_string(),
    )
  }
  for index in 0..<expected.length() {
    let entry = match expected[index] {
      Object(fields) => fields
      _ =>
        return Fail(
          "expect.routes[" + index.to_string() + "] must be an object",
        )
    }
    let destination_kind = match
      multarea_expected_string(entry, "destination_kind", index) {
      Ok(value) => value
      Err(message) => return Fail(message)
    }
    if routes[index].destination_kind.name() != destination_kind {
      return multarea_route_difference(
        index,
        "destination_kind",
        routes[index].destination_kind.name(),
        destination_kind,
      )
    }
    let destination = match
      multarea_expected_string(entry, "destination", index) {
      Ok(value) => value
      Err(message) => return Fail(message)
    }
    if @bytes.dotted_quad(routes[index].destination_id) != destination {
      return multarea_route_difference(
        index,
        "destination",
        @bytes.dotted_quad(routes[index].destination_id),
        destination,
      )
    }
    let mask = match multarea_expected_string(entry, "mask", index) {
      Ok(value) => value
      Err(message) => return Fail(message)
    }
    if @bytes.dotted_quad(routes[index].mask) != mask {
      return multarea_route_difference(
        index,
        "mask",
        @bytes.dotted_quad(routes[index].mask),
        mask,
      )
    }
    let path_type = match multarea_expected_string(entry, "path_type", index) {
      Ok(value) => value
      Err(message) => return Fail(message)
    }
    if routes[index].path_type.name() != path_type {
      return multarea_route_difference(
        index,
        "path_type",
        routes[index].path_type.name(),
        path_type,
      )
    }
    let cost = match multarea_expected_int(entry, "cost", index) {
      Ok(value) => value
      Err(message) => return Fail(message)
    }
    if routes[index].cost != cost {
      return multarea_route_difference(
        index,
        "cost",
        routes[index].cost.to_string(),
        cost.to_string(),
      )
    }
    let type2_cost = match multarea_expected_int(entry, "type2_cost", index) {
      Ok(value) => value
      Err(message) => return Fail(message)
    }
    if routes[index].type2_cost != type2_cost {
      return multarea_route_difference(
        index,
        "type2_cost",
        routes[index].type2_cost.to_string(),
        type2_cost.to_string(),
      )
    }
    let area_id = match multarea_expected_string(entry, "area_id", index) {
      Ok(value) => value
      Err(message) => return Fail(message)
    }
    if @bytes.dotted_quad(routes[index].area_id) != area_id {
      return multarea_route_difference(
        index,
        "area_id",
        @bytes.dotted_quad(routes[index].area_id),
        area_id,
      )
    }
    let status = check_paths(entry, routes[index].equal_paths, index)
    if status is Fail(_) {
      return status
    }
    let path_count = match multarea_expected_int(entry, "path_count", index) {
      Ok(value) => value
      Err(message) => return Fail(message)
    }
    if routes[index].equal_paths.length() != path_count {
      return multarea_route_difference(
        index,
        "path_count",
        routes[index].equal_paths.length().to_string(),
        path_count.to_string(),
      )
    }
  }
  Pass
}

///|
fn multarea_expected_string(
  object : Map[String, Json],
  key : String,
  index : Int32,
) -> Result[String, String] {
  match object.get(key) {
    Some(String(value)) => Ok(value)
    _ =>
      Err(
        "expect.routes[" +
        index.to_string() +
        "] missing string field '" +
        key +
        "'",
      )
  }
}

///|
fn multarea_expected_int(
  object : Map[String, Json],
  key : String,
  index : Int32,
) -> Result[Int32, String] {
  match object.get(key) {
    Some(Number(value, repr~)) if @number.exact_integer(repr) &&
      value >= 0.0 &&
      value <= 2147483647.0 &&
      value.to_int().to_double() == value => Ok(value.to_int())
    _ =>
      Err(
        "expect.routes[" +
        index.to_string() +
        "] missing integer field '" +
        key +
        "'",
      )
  }
}

///|
fn multarea_route_difference(
  index : Int32,
  field : String,
  actual : String,
  expected : String,
) -> CaseStatus {
  Fail(
    "route[" +
    index.to_string() +
    "] " +
    field +
    " " +
    actual +
    " != " +
    expected,
  )
}
