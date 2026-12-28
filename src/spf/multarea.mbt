///|
#derive(Eq)
pub(all) enum PathType {
  IntraArea
  InterArea
  Type1External
  Type2External
}

///|
pub fn PathType::name(self : PathType) -> String {
  match self {
    IntraArea => "intra_area"
    InterArea => "inter_area"
    Type1External => "type_1_external"
    Type2External => "type_2_external"
  }
}

///|
#derive(Eq)
pub(all) struct ParsedRoute {
  destination_kind : RouteKind
  destination_id : Int64
  mask : Int64
  path_type : PathType
  cost : Int32
  type2_cost : Int32
  area_id : Int64
  advertising_router : Int64
  equal_paths : Array[RoutePath]
  lsa_origin : String
}

///|
pub(all) struct AreaRange {
  prefix : Int64
  mask : Int64
  active : Bool
}

///|
/// AS-external-LSAs are in each attached area's LSDB. Callers load a snapshot
/// from each area; duplicate instances from other areas are not reprocessed.
pub(all) struct AreaInput {
  area_id : Int64
  db : @lsdb.Lsdb
  externals : Array[@lsa.Lsa]
  ranges : Array[AreaRange]
}

///|
pub(all) struct RouteTable {
  root : Int64
  areas : Array[AreaInput]
  rfc1583_compatible : Bool
  mut routes : Array[ParsedRoute]
  /// Unmodified section 16.1 routes used to undo a transit improvement.
  mut internal : Array[ParsedRoute]
  transit_areas : Array[Int64]
  interface_of : (Int64, Int64) -> Int64
  mut dijkstra_runs : Int32
  mut summary_examined : Int32
  mut external_examined : Int32
  mut incremental_action : String
}

///|
const LS_INFINITY : Int32 = 0xffffff

///|
fn route_advertising_router_from_spf(
  route : SpfRoute,
  area : Int64,
) -> ParsedRoute {
  {
    destination_kind: route.destination_kind,
    destination_id: route.destination_id,
    mask: route.mask,
    path_type: IntraArea,
    cost: route.cost,
    type2_cost: 0,
    area_id: area,
    advertising_router: route.advertising_router(),
    equal_paths: route.paths().map(fn(path) { { ..path, area_id: area, } }),
    lsa_origin: route.lsa_origin,
  }
}

///|
/// Network destinations are identified by (prefix, mask). Router entries
/// are per area. Stage 16.1 runs before 16.2, so only an equal or better
/// path of the same type can replace the existing entry.
fn install_internal(
  routes : Array[ParsedRoute],
  candidate : ParsedRoute,
) -> Unit {
  for i in 0..<routes.length() {
    let old = routes[i]
    if !same_key_values(
        old,
        candidate.destination_kind,
        candidate.destination_id,
        candidate.mask,
      ) ||
      (old.destination_kind == RouteRouter && old.area_id != candidate.area_id) {
      continue
    }
    if old.path_type != candidate.path_type {
      return
    }
    if candidate.cost < old.cost {
      routes[i] = candidate
    } else if candidate.cost == old.cost && candidate.area_id == old.area_id {
      // Sections 11 and 16.8 keep one associated area per internal network.
      // On equal cost, retain the first area in numeric order. Transit paths
      // are merged separately by improve_backbone without changing that area.
      routes[i] = {
        ..old,
        equal_paths: merge_route_paths(old.equal_paths, candidate.equal_paths),
      }
    }
    return
  }
  routes.push(candidate)
}

///|
/// A stable area order makes the representative origin of an ECMP route
/// independent of the caller's order. Never reorder the caller's array.
fn ordered_areas(
  areas : Array[AreaInput],
) -> Array[AreaInput] raise @bytes.OspfError {
  let copy = areas.copy()
  copy.sort_by(fn(a, b) { a.area_id.compare(b.area_id) })
  for i in 1..<copy.length() {
    if copy[i].area_id == copy[i - 1].area_id {
      raise @bytes.InvalidValue("areas.area_id", "duplicate area")
    }
  }
  copy
}

///|
/// Deterministic routing-table order: routers before networks, destination ID,
/// mask (most specific first), associated area, path type, advertising router.
fn ordered_routes(routes : Array[ParsedRoute]) -> Array[ParsedRoute] {
  let copy = routes.copy()
  copy.sort_by(fn(left, right) {
    if left.destination_kind != right.destination_kind {
      if left.destination_kind == RouteRouter {
        -1
      } else {
        1
      }
    } else if left.destination_id != right.destination_id {
      left.destination_id.compare(right.destination_id)
    } else if left.mask != right.mask {
      right.mask.compare(left.mask)
    } else if left.area_id != right.area_id {
      left.area_id.compare(right.area_id)
    } else if left.path_type != right.path_type {
      left.path_type.name().compare(right.path_type.name())
    } else {
      left.advertising_router.compare(right.advertising_router)
    }
  })
  copy
}

///|
fn usable(lsa : @lsa.Lsa, root : Int64, cost : Int32) -> Bool {
  lsa.header.ls_age < @lsdb.MAX_AGE &&
  lsa.header.advertising_router != root &&
  cost >= 0 &&
  cost < LS_INFINITY
}

///|
fn is_active_range(area : AreaInput, destination : Int64, mask : Int64) -> Bool {
  for range in area.ranges {
    if range.active && range.prefix == destination && range.mask == mask {
      return true
    }
  }
  false
}

///|
fn summary_fields(lsa : @lsa.Lsa) -> (RouteKind, Int64, Int64, Int32)? {
  match lsa.body {
    @lsa.LsaBody::Summary(body) =>
      if lsa.header.ls_type == @lsa.LsaType::SummaryIp &&
        valid_network_mask(body.network_mask) {
        Some(
          (
            RouteNetwork,
            lsa.header.link_state_id & body.network_mask,
            body.network_mask,
            body.metric,
          ),
        )
      } else if lsa.header.ls_type == @lsa.LsaType::SummaryAsbr &&
        body.network_mask == 0 {
        Some((RouteRouter, lsa.header.link_state_id, 0, body.metric))
      } else {
        None
      }
    _ => None
  }
}

///|
fn br_route(
  routes : Array[ParsedRoute],
  adv : Int64,
  area : Int64,
) -> ParsedRoute? {
  for route in routes {
    if route.destination_kind == RouteRouter &&
      route.destination_id == adv &&
      route.area_id == area &&
      route.path_type == IntraArea {
      return Some(route)
    }
  }
  None
}

///|
/// Section 16.2 must finish before 16.3. Even if its tree contains a V bit,
/// a single attached area is the primary summary source.
fn install_summaries(
  table : RouteTable,
  only : (RouteKind, Int64, Int64)?,
) -> Unit {
  for transit in [false, true] {
    for area in table.areas {
      if transit {
        if !table.transit_areas.contains(area.area_id) {
          continue
        }
      } else if table.areas.length() > 1 && area.area_id != 0 {
        continue
      }
      for lsa in area.db.sorted_entries() {
        let (kind, destination, mask, metric) = match summary_fields(lsa) {
          Some(fields) => fields
          None => continue
        }
        if only is Some((k, d, m)) &&
          (kind != k || destination != d || mask != m) {
          continue
        }
        table.summary_examined = table.summary_examined + 1
        if !usable(lsa, table.root, metric) {
          continue
        }
        if !transit &&
          kind == RouteNetwork &&
          table.areas.any(fn(a) { is_active_range(a, destination, mask) }) {
          continue
        }
        let adv = lsa.header.advertising_router
        if !router_flag(area, adv, external=false) {
          continue
        }
        let br = match br_route(table.internal, adv, area.area_id) {
          Some(value) => value
          None => continue
        }
        let cost = match path_cost(br.cost, metric) {
          Some(value) => value
          None => continue
        }
        let paths = br.equal_paths.map(fn(path) {
          { ..path, advertising_router: adv, }
        })
        let candidate : ParsedRoute = {
          destination_kind: kind,
          destination_id: destination,
          mask,
          path_type: InterArea,
          cost,
          type2_cost: 0,
          area_id: area.area_id,
          advertising_router: adv,
          equal_paths: paths,
          lsa_origin: lsa.header.key(),
        }
        if transit {
          improve_backbone(table.routes, candidate)
        } else {
          install_internal(table.routes, candidate)
        }
      }
    }
  }
}

///|
/// A route to an ABR alone does not make that router an ASBR or vice versa.
fn router_flag(area : AreaInput, id : Int64, external~ : Bool) -> Bool {
  match area.db.lookup_usable(1, id, id) {
    Some(lsa) =>
      match lsa.body {
        @lsa.LsaBody::Router(router) =>
          if external {
            router.e_bit
          } else {
            router.b_bit
          }
        _ => false
      }
    None => false
  }
}

///|
/// Section 16.3 changes cost and next hops, preserving backbone association.
fn improve_backbone(
  routes : Array[ParsedRoute],
  candidate : ParsedRoute,
) -> Unit {
  for i in 0..<routes.length() {
    let old = routes[i]
    if old.area_id != 0 ||
      !same_key_values(
        old,
        candidate.destination_kind,
        candidate.destination_id,
        candidate.mask,
      ) ||
      (old.path_type != IntraArea && old.path_type != InterArea) {
      continue
    }
    if candidate.cost < old.cost {
      routes[i] = {
        ..old,
        cost: candidate.cost,
        equal_paths: candidate.equal_paths,
      }
    } else if candidate.cost == old.cost {
      routes[i] = {
        ..old,
        equal_paths: merge_route_paths(old.equal_paths, candidate.equal_paths),
      }
    }
    return
  }
}

///|
/// AS-scoped copies compete by section 13.1 before MaxAge filtering. A newer
/// withdrawal in another area must suppress an older live instance.
fn unique_externals(table : RouteTable) -> Array[@lsa.Lsa] {
  let db = @lsdb.Lsdb::new()
  for area in table.areas {
    for lsa in area.externals {
      if lsa.header.ls_type == AsExternal &&
        lsa.body is @lsa.LsaBody::AsExternal(_) {
        let _ = db.install(lsa)
      }
    }
  }
  db.sorted_entries()
}

///|
fn internal_path_class(route : ParsedRoute) -> Int32 {
  if route.path_type == IntraArea && route.area_id != 0 {
    0
  } else {
    1
  }
}

///|
/// Keep the internal preference until comparison is complete. Once a route
/// is labelled E1/E2 its public path_type no longer says how the ASBR was reached.
priv struct ExternalCandidate {
  route : ParsedRoute
  preference : Int32
}

///|
/// RFC 2328 16.4 step 6(b-d), in precedence order.
fn compare_external(a : ExternalCandidate, b : ExternalCandidate) -> Int32 {
  if a.route.path_type != b.route.path_type {
    if a.route.path_type == Type1External {
      -1
    } else {
      1
    }
  } else if a.route.type2_cost != b.route.type2_cost {
    a.route.type2_cost.compare(b.route.type2_cost)
  } else if a.preference != b.preference {
    a.preference.compare(b.preference)
  } else {
    a.route.cost.compare(b.route.cost)
  }
}

///|
fn consider_external(
  best : Array[ExternalCandidate],
  candidate : ExternalCandidate,
) -> Unit {
  let route = candidate.route
  for i in 0..<best.length() {
    let old = best[i]
    if old.route.destination_id != route.destination_id ||
      old.route.mask != route.mask {
      continue
    }
    let order = compare_external(candidate, old)
    if order < 0 {
      best[i] = candidate
    } else if order == 0 {
      best[i] = {
        ..old,
        route: {
          ..old.route,
          equal_paths: merge_route_paths(
            old.route.equal_paths,
            route.equal_paths,
          ),
        },
      }
    }
    return
  }
  best.push(candidate)
}

///|
fn install_externals(table : RouteTable, only : (Int64, Int64)?) -> Unit {
  let retained : Array[ParsedRoute] = []
  for route in table.routes {
    if route.path_type == IntraArea || route.path_type == InterArea {
      retained.push(route)
    } else if only is Some((id, mask)) &&
      (id != route.destination_id || mask != route.mask) {
      retained.push(route)
    }
  }
  table.routes = retained
  if only is Some((id, mask)) && table.lookup(RouteNetwork, id, mask) is Some(_) {
    return
  }
  let best : Array[ExternalCandidate] = []
  for lsa in unique_externals(table) {
    let body = match lsa.body {
      @lsa.LsaBody::AsExternal(value) => value
      _ => continue
    }
    let destination = lsa.header.link_state_id & body.network_mask
    if only is Some((id, mask)) &&
      (id != destination || mask != body.network_mask) {
      continue
    }
    table.external_examined = table.external_examined + 1
    if !usable(lsa, table.root, body.metric) ||
      !valid_network_mask(body.network_mask) ||
      table.lookup(RouteNetwork, destination, body.network_mask) is Some(_) {
      continue
    }
    if external_candidate(table, lsa, body) is Some(candidate) {
      consider_external(best, candidate)
    }
  }
  for candidate in best {
    table.routes.push(candidate.route)
  }
}

///|
fn external_candidate(
  table : RouteTable,
  lsa : @lsa.Lsa,
  body : @lsa.AsExternalLsa,
) -> ExternalCandidate? {
  let asbrs : Array[ParsedRoute] = []
  for route in table.routes {
    if route.destination_kind != RouteRouter ||
      route.destination_id != lsa.header.advertising_router {
      continue
    }
    if route.path_type == InterArea ||
      table.areas.any(fn(area) {
        area.area_id == route.area_id &&
        router_flag(area, route.destination_id, external=true)
      }) {
      asbrs.push(route)
    }
  }
  if asbrs.is_empty() {
    return None
  }
  let destination = lsa.header.link_state_id & body.network_mask
  let forward = if body.forwarding_address == 0 {
    match preferred_asbr(asbrs, table.rfc1583_compatible) {
      Some(value) => value
      None => return None
    }
  } else {
    match lookup_longest(table, body.forwarding_address) {
      Some(value) => value
      None => return None
    }
  }
  let cost = if body.e_bit {
    forward.cost
  } else {
    match path_cost(forward.cost, body.metric) {
      Some(value) => value
      None => return None
    }
  }
  // Two internal advertisers may share a first hop. After projecting both
  // onto this ASBR their (hop, advertiser, area) tuples can be identical.
  let paths = forward.equal_paths.map(fn(path) {
    let hop = if body.forwarding_address != 0 &&
      directly_attached(table, forward, path) {
      { ..path.next_hop, next_router: body.forwarding_address, }
    } else {
      path.next_hop
    }
    {
      ..path,
      next_hop: hop,
      advertising_router: lsa.header.advertising_router,
    }
  })
  let candidate : ParsedRoute = {
    destination_kind: RouteNetwork,
    destination_id: destination,
    mask: body.network_mask,
    path_type: if body.e_bit {
      Type2External
    } else {
      Type1External
    },
    cost,
    type2_cost: if body.e_bit {
      body.metric
    } else {
      0
    },
    area_id: forward.area_id,
    advertising_router: lsa.header.advertising_router,
    equal_paths: merge_route_paths([], paths),
    lsa_origin: lsa.header.key(),
  }
  Some({
    route: candidate,
    preference: if table.rfc1583_compatible {
      0
    } else {
      internal_path_class(forward)
    },
  })
}

///|
/// A zero next-router field alone is inconclusive: routes inherited over
/// point-to-point links have it too. Check for a local stub or a direct
/// edge to this exact broadcast network before substituting the FA.
fn directly_attached(
  table : RouteTable,
  forward : ParsedRoute,
  path : RoutePath,
) -> Bool {
  if forward.path_type != IntraArea || path.next_hop.next_router != 0 {
    return false
  }
  for area in table.areas {
    if area.area_id != path.area_id {
      continue
    }
    guard area.db.lookup_usable(1, table.root, table.root) is Some(root) &&
      root.body is @lsa.LsaBody::Router(router) else {
      return false
    }
    for link in router.links {
      if link.metric != forward.cost ||
        (link.link_id & forward.mask) != forward.destination_id {
        continue
      }
      if link.kind == StubNetwork &&
        link.link_data == forward.mask &&
        path.advertising_router == table.root {
        return true
      }
      if link.kind == TransitNetwork &&
        area.db.lookup_usable(2, link.link_id, path.advertising_router)
        is Some(lsa) &&
        lsa.body is @lsa.LsaBody::Network(network) &&
        network.network_mask == forward.mask &&
        network.attached_routers.contains(table.root) {
        let address = if link.link_data == 0 {
          (table.interface_of)(table.root, link.link_id)
        } else {
          link.link_data
        }
        if address == path.next_hop.interface {
          return true
        }
      }
    }
  }
  false
}

///|
fn lookup_longest(table : RouteTable, address : Int64) -> ParsedRoute? {
  let mut best : ParsedRoute? = None
  for route in table.routes {
    if route.destination_kind == RouteNetwork &&
      route.destination_id == (address & route.mask) &&
      (route.path_type == IntraArea || route.path_type == InterArea) {
      match best {
        None => best = Some(route)
        Some(old) =>
          if route.mask > old.mask ||
            (route.mask == old.mask && route.cost < old.cost) {
            best = Some(route)
          }
      }
    }
  }
  // Section 11.1: an active aggregate is a discard entry. An uncovered
  // address in it cannot fall through to a less specific route or default.
  if best is Some(route) {
    for area in table.areas {
      for range in area.ranges {
        if range.active &&
          range.mask > route.mask &&
          (address & range.mask) == range.prefix {
          return None
        }
      }
    }
  }
  best
}

///|
fn preferred_asbr(
  routes : Array[ParsedRoute],
  compatible : Bool,
) -> ParsedRoute? {
  let non_backbone : Array[ParsedRoute] = []
  if !compatible {
    for route in routes {
      if route.path_type == IntraArea && route.area_id != 0 {
        non_backbone.push(route)
      }
    }
  }
  let pool = if non_backbone.length() > 0 { non_backbone } else { routes }
  let mut best : ParsedRoute? = None
  for route in pool {
    match best {
      None => best = Some(route)
      Some(old) =>
        if route.cost < old.cost ||
          (route.cost == old.cost && route.area_id > old.area_id) {
          best = Some(route)
        }
    }
  }
  best
}

///|
pub fn RouteTable::compute(
  areas : Array[AreaInput],
  root : Int64,
  compatible : Bool,
  interface_of : (Int64, Int64) -> Int64,
) -> RouteTable raise @bytes.OspfError {
  let table : RouteTable = {
    root,
    areas: ordered_areas(areas),
    rfc1583_compatible: compatible,
    interface_of,
    routes: [],
    internal: [],
    transit_areas: [],
    dijkstra_runs: 0,
    summary_examined: 0,
    external_examined: 0,
    incremental_action: "full",
  }
  for area in table.areas {
    let spf = compute_spf(area.db, root, interface_of)
    table.dijkstra_runs = table.dijkstra_runs + 1
    if table.areas.length() > 1 && area.area_id != 0 && spf.transit_capability {
      table.transit_areas.push(area.area_id)
    }
    for route in spf.routes {
      install_internal(
        table.routes,
        route_advertising_router_from_spf(route, area.area_id),
      )
    }
  }
  table.internal = table.routes.copy()
  install_summaries(table, None)
  install_externals(table, None)
  table.routes = ordered_routes(table.routes)
  table
}

///|
/// Update the area DB first. The changed LSA identifies the affected key.
/// Router/network changes require compute(). If the prefix or mask changes,
/// invalidate the old destination and the new destination separately.
pub fn RouteTable::incremental_summary(
  self : RouteTable,
  changed : @lsa.Lsa,
  area_id : Int64,
) -> Unit raise @bytes.OspfError {
  let (kind, destination, mask, _) = match summary_fields(changed) {
    Some(value) => value
    None => return
  }
  if !self.areas.any(fn(a) { a.area_id == area_id }) {
    raise @bytes.InvalidValue(
      "area_id", "changed summary is outside this table",
    )
  }
  let transit = self.transit_areas.contains(area_id)
  if self.areas.length() > 1 && area_id != 0 && !transit {
    self.incremental_action = "summary_ignored"
    return
  }
  // Undo even intra-area transit improvements, starting with the original
  // area trees. Preserve unrelated destinations and all their paths.
  let old = backbone_cost(self.routes, kind, destination, mask)
  let retained : Array[ParsedRoute] = []
  for route in self.routes {
    if !same_key_values(route, kind, destination, mask) {
      retained.push(route)
    }
  }
  for route in self.internal {
    if same_key_values(route, kind, destination, mask) {
      retained.push(route)
    }
  }
  self.routes = retained
  install_summaries(self, Some((kind, destination, mask)))
  let after = self.lookup(kind, destination, mask)
  if transit &&
    old is Some(previous) &&
    (match backbone_cost(self.routes, kind, destination, mask) {
      Some(now) => now > previous
      None => true
    }) {
    // Section 16.5 case 2 mandates a full rerun for a cost increase.
    let full = RouteTable::compute(
      self.areas,
      self.root,
      self.rfc1583_compatible,
      self.interface_of,
    )
    self.routes = full.routes
    self.internal = full.internal
    self.dijkstra_runs = self.dijkstra_runs + full.dijkstra_runs
    self.summary_examined = self.summary_examined + full.summary_examined
    self.external_examined = self.external_examined + full.external_examined
    self.incremental_action = "transit_full_recompute"
    return
  }
  if kind == RouteRouter || covers_forwarding_address(self, destination, mask) {
    install_externals(self, None)
    self.incremental_action = "summary_recheck_externals"
  } else {
    if after is None {
      install_externals(self, Some((destination, mask)))
    }
    self.incremental_action = "summary_destination_only"
  }
  self.routes = ordered_routes(self.routes)
}

///|
/// Section 16.5 case 2 compares the affected backbone entry, never an
/// external route or a different area's route for the same ASBR. During
/// partial updates the rebuilt entries need not yet be in output order.
fn backbone_cost(
  routes : Array[ParsedRoute],
  kind : RouteKind,
  destination : Int64,
  mask : Int64,
) -> Int32? {
  for route in routes {
    if route.area_id == 0 &&
      (route.path_type == IntraArea || route.path_type == InterArea) &&
      same_key_values(route, kind, destination, mask) {
      return Some(route.cost)
    }
  }
  None
}

///|
fn covers_forwarding_address(
  table : RouteTable,
  destination : Int64,
  mask : Int64,
) -> Bool {
  for area in table.areas {
    for lsa in area.externals {
      if lsa.body is @lsa.LsaBody::AsExternal(body) &&
        body.forwarding_address != 0 &&
        (body.forwarding_address & mask) == destination {
        return true
      }
    }
  }
  false
}

///|
/// Update the external snapshot first. Only the specified prefix is rebuilt.
pub fn RouteTable::incremental_external(
  self : RouteTable,
  changed : @lsa.Lsa,
) -> Unit {
  if changed.body is @lsa.LsaBody::AsExternal(body) {
    let destination = changed.header.link_state_id & body.network_mask
    install_externals(self, Some((destination, body.network_mask)))
    self.incremental_action = "external_destination_only"
    self.routes = ordered_routes(self.routes)
  }
}

///|
fn same_key_values(
  route : ParsedRoute,
  kind : RouteKind,
  destination : Int64,
  mask : Int64,
) -> Bool {
  route.destination_kind == kind &&
  route.destination_id == destination &&
  route.mask == mask
}

///|
pub fn RouteTable::lookup(
  self : RouteTable,
  kind : RouteKind,
  destination : Int64,
  mask : Int64,
) -> ParsedRoute? {
  lookup_exact(self.routes, kind, destination, mask)
}

///|
fn lookup_exact(
  routes : Array[ParsedRoute],
  kind : RouteKind,
  destination : Int64,
  mask : Int64,
) -> ParsedRoute? {
  for route in routes {
    if same_key_values(route, kind, destination, mask) {
      return Some(route)
    }
  }
  None
}
