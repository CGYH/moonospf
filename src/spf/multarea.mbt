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
  mut internal : Array[ParsedRoute]
  mut dijkstra_runs : Int32
  mut summary_examined : Int32
  mut external_examined : Int32
  mut incremental_action : String
}

///|
const LS_INFINITY : Int32 = 0xffffff

///|
fn rank(kind : PathType) -> Int32 {
  match kind {
    IntraArea => 0
    InterArea => 1
    Type1External => 2
    Type2External => 3
  }
}

///|
fn clone_routes(routes : Array[ParsedRoute]) -> Array[ParsedRoute] {
  let out : Array[ParsedRoute] = []
  for route in routes {
    out.push(route)
  }
  out
}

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
    equal_paths: route.paths(),
    lsa_origin: route.lsa_origin,
  }
}

///|
fn exact_routes(
  table : Array[ParsedRoute],
  kind : RouteKind,
  destination : Int64,
  mask : Int64,
) -> Array[ParsedRoute] {
  let out : Array[ParsedRoute] = []
  for route in table {
    if route.destination_kind == kind &&
      route.destination_id == destination &&
      route.mask == mask {
      out.push(route)
    }
  }
  out
}

///|
fn preferred(routes : Array[ParsedRoute], compatible : Bool) -> ParsedRoute? {
  let mut best : ParsedRoute? = None
  for route in routes {
    match best {
      None => best = Some(route)
      Some(current) =>
        if candidate_better(route, current, compatible) {
          best = Some(route)
        }
    }
  }
  best
}

///|
/// Preference for an internal path used by an AS-external path (16.4.1).
fn internal_path_class(route : ParsedRoute) -> Int32 {
  if route.path_type == IntraArea && route.area_id != 0 {
    0
  } else {
    1
  }
}

///|
fn candidate_better(
  candidate : ParsedRoute,
  current : ParsedRoute,
  compatible : Bool,
) -> Bool {
  if rank(candidate.path_type) != rank(current.path_type) {
    return rank(candidate.path_type) < rank(current.path_type)
  }
  if !compatible &&
    (
      candidate.path_type == Type1External ||
      candidate.path_type == Type2External
    ) &&
    internal_path_class(candidate) != internal_path_class(current) {
    return internal_path_class(candidate) < internal_path_class(current)
  }
  external_better(candidate, current)
}

///|
fn external_better(candidate : ParsedRoute, current : ParsedRoute) -> Bool {
  if rank(candidate.path_type) != rank(current.path_type) {
    return rank(candidate.path_type) < rank(current.path_type)
  }
  if candidate.path_type == Type2External &&
    candidate.type2_cost != current.type2_cost {
    return candidate.type2_cost < current.type2_cost
  }
  candidate.cost < current.cost
}

///|
fn same_key(left : ParsedRoute, right : ParsedRoute) -> Bool {
  left.destination_kind == right.destination_kind &&
  left.destination_id == right.destination_id &&
  left.mask == right.mask
}

///|
fn same_path(left : ParsedRoute, right : ParsedRoute) -> Bool {
  same_key(left, right) &&
  left.path_type == right.path_type &&
  left.area_id == right.area_id &&
  left.cost == right.cost &&
  left.type2_cost == right.type2_cost
}

///|
fn replace_exact(
  routes : Array[ParsedRoute],
  route : ParsedRoute,
) -> Array[ParsedRoute] {
  let out : Array[ParsedRoute] = []
  for old in routes {
    if !same_key(old, route) {
      out.push(old)
    }
  }
  out.push(route)
  out
}

///|
/// An ASBR selection is one preferred area entry (16.4 step 3), not an ECMP
/// merge across areas. Network summaries, on the other hand, retain all equal
/// paths of the winning path type and associated area.
fn replace_area(
  routes : Array[ParsedRoute],
  route : ParsedRoute,
) -> Array[ParsedRoute] {
  let out : Array[ParsedRoute] = []
  for old in routes {
    if !same_key(old, route) ||
      old.area_id != route.area_id ||
      old.path_type != route.path_type {
      out.push(old)
    }
  }
  out.push(route)
  out
}

///|
fn merge_at(
  routes : Array[ParsedRoute],
  candidate : ParsedRoute,
  compatible : Bool,
) -> Array[ParsedRoute] {
  if candidate.destination_kind == RouteRouter {
    return merge_router(routes, candidate, compatible)
  }
  let relevant = exact_routes(
    routes,
    candidate.destination_kind,
    candidate.destination_id,
    candidate.mask,
  )
  match preferred(relevant, compatible) {
    None => {
      let out = clone_routes(routes)
      out.push(candidate)
      out
    }
    Some(current) => {
      if current.path_type == IntraArea &&
        candidate.path_type != IntraArea &&
        candidate.destination_kind == RouteNetwork {
        return routes
      }
      if candidate.path_type == PathType::IntraArea &&
        current.path_type != IntraArea &&
        candidate.destination_kind == RouteNetwork {
        let out : Array[ParsedRoute] = []
        for old in routes {
          if !same_key(old, candidate) {
            out.push(old)
          }
        }
        out.push(candidate)
        out
      } else if same_path(current, candidate) {
        let replacement = {
          ..current,
          equal_paths: merge_route_paths(
            current.equal_paths,
            candidate.equal_paths,
          ),
        }
        if candidate.destination_kind == RouteRouter {
          replace_area(routes, replacement)
        } else {
          replace_exact(routes, replacement)
        }
      } else if candidate.path_type == current.path_type &&
        candidate.cost == current.cost &&
        candidate.type2_cost == current.type2_cost &&
        (
          compatible ||
          current.path_type == IntraArea ||
          current.path_type == InterArea
        ) &&
        (
          candidate.destination_kind == RouteNetwork ||
          candidate.area_id == current.area_id
        ) {
        let replacement = {
          ..current,
          equal_paths: merge_route_paths(
            current.equal_paths,
            candidate.equal_paths,
          ),
        }
        if candidate.destination_kind == RouteRouter {
          replace_area(routes, replacement)
        } else {
          replace_exact(routes, replacement)
        }
      } else if candidate_better(candidate, current, compatible) {
        if candidate.destination_kind == RouteRouter {
          replace_area(routes, candidate)
        } else {
          replace_exact(routes, candidate)
        }
      } else {
        routes
      }
    }
  }
}

///|
/// Router destinations can have one routing-table entry per attached area.
/// Preference therefore selects an entry, and only equal-cost entries in that
/// same area/path type contribute next hops to it.
fn merge_router(
  routes : Array[ParsedRoute],
  candidate : ParsedRoute,
  compatible : Bool,
) -> Array[ParsedRoute] {
  let current = preferred(
    exact_routes(
      routes,
      candidate.destination_kind,
      candidate.destination_id,
      candidate.mask,
    ),
    compatible,
  )
  match current {
    None => {
      let out = clone_routes(routes)
      out.push(candidate)
      out
    }
    Some(old) =>
      if candidate_better(candidate, old, compatible) {
        replace_area(routes, candidate)
      } else if same_path(old, candidate) {
        replace_area(routes, {
          ..old,
          equal_paths: merge_route_paths(old.equal_paths, candidate.equal_paths),
        })
      } else {
        routes
      }
  }
}

///|
/// Deterministic routing-table order: destination kind name, destination ID,
/// mask (most specific first), associated area, path type, advertising router.
fn normalize(routes : Array[ParsedRoute]) -> Array[ParsedRoute] {
  let copy : Array[ParsedRoute] = []
  for route in routes {
    copy.push(route)
  }
  for i in 1..<copy.length() {
    let mut j = i
    while j > 0 && before(copy[j], copy[j - 1]) {
      let temp = copy[j - 1]
      copy.set(j - 1, copy[j])
      copy.set(j, temp)
      j = j - 1
    }
  }
  copy
}

///|
fn ordered_routes(routes : Array[ParsedRoute]) -> Array[ParsedRoute] {
  normalize(routes)
}

///|
fn before(left : ParsedRoute, right : ParsedRoute) -> Bool {
  if left.destination_kind.name() != right.destination_kind.name() {
    left.destination_kind.name() < right.destination_kind.name()
  } else if left.destination_id != right.destination_id {
    left.destination_id < right.destination_id
  } else if left.mask != right.mask {
    left.mask > right.mask
  } else if left.area_id != right.area_id {
    left.area_id < right.area_id
  } else if left.path_type.name() != right.path_type.name() {
    left.path_type.name() < right.path_type.name()
  } else {
    left.advertising_router < right.advertising_router
  }
}

///|
fn usable(lsa : @lsa.Lsa, root : Int64, cost : Int32) -> Bool {
  lsa.header.ls_age < @lsdb.MAX_AGE &&
  lsa.header.advertising_router != root &&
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
      if lsa.header.ls_type == @lsa.LsaType::SummaryIp {
        Some(
          (
            RouteNetwork,
            lsa.header.link_state_id & body.network_mask,
            body.network_mask,
            body.metric,
          ),
        )
      } else if lsa.header.ls_type == @lsa.LsaType::SummaryAsbr {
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
/// A router with usable intra-area routes in more than one area is an ABR for
/// routing-table calculation purposes. Its own B bit alone is not sufficient
/// evidence that multiple areas are actively attached.
fn transit_abr(areas : Array[AreaInput], root : Int64) -> Bool {
  let mut attached = 0
  for area in areas {
    if area.db.lookup_usable(1, root, root) is Some(_) {
      attached = attached + 1
    }
  }
  attached > 1
}

///|
/// RFC 2328 16.2: an ABR examines backbone summaries; a router attached to a
/// single area examines that area's summaries. Transit summaries are a later,
/// separate pass (16.3), never a source of otherwise unreachable routes.
fn install_summaries(table : RouteTable) -> Unit {
  for area in table.areas {
    let transit = area.area_id != 0 && area_transit_capability(area, table.root)
    if area.area_id != 0 && table.areas.length() > 1 && !transit {
      continue
    }
    for lsa in area.db.by_type(3) {
      install_one_summary(table, lsa, area, transit, None)
    }
    for lsa in area.db.by_type(4) {
      install_one_summary(table, lsa, area, transit, None)
    }
  }
}

///|
fn install_incremental_summaries(
  table : RouteTable,
  destination : Int64,
) -> Unit {
  for area in table.areas {
    let transit = area.area_id != 0 && area_transit_capability(area, table.root)
    if !transit && area.area_id != 0 && table.areas.length() > 1 {
      continue
    }
    for lsa in area.db.by_type(3) {
      install_one_summary(table, lsa, area, transit, Some(destination))
    }
    for lsa in area.db.by_type(4) {
      install_one_summary(table, lsa, area, transit, Some(destination))
    }
  }
}

///|
/// The calculating ABR's own V bit marks an attached area as transit capable;
/// received V bits from other routers do not prove that one of its own virtual
/// links is fully adjacent.
fn area_transit_capability(area : AreaInput, root : Int64) -> Bool {
  if area.area_id == 0 {
    return false
  }
  match area.db.lookup_usable(1, root, root) {
    Some(lsa) =>
      match lsa.body {
        @lsa.LsaBody::Router(router) => router.v_bit
        _ => false
      }
    None => false
  }
}

///|
fn install_one_summary(
  table : RouteTable,
  lsa : @lsa.Lsa,
  area : AreaInput,
  transit : Bool,
  destination_filter : Int64?,
) -> Unit {
  table.summary_examined = table.summary_examined + 1
  let fields = match summary_fields(lsa) {
    Some(value) => value
    None => return
  }
  let (kind, destination, mask, metric) = fields
  if !usable(lsa, table.root, metric) ||
    (match destination_filter {
      Some(value) => value != destination
      None => false
    }) {
    return
  }
  if !transit &&
    kind == RouteNetwork &&
    is_active_range(area, destination, mask) {
    return
  }
  let br = match
    br_route(table.internal, lsa.header.advertising_router, area.area_id) {
    Some(value) => value
    None => return
  }
  let cost = br.cost + metric
  if transit {
    let existing = match exact_routes(table.routes, kind, destination, mask) {
      [value, ..] => value
      [] => return
    }
    if existing.area_id != 0 ||
      (existing.path_type != IntraArea && existing.path_type != InterArea) {
      return
    }
    if cost < existing.cost {
      table.routes = replace_exact(table.routes, {
        ..existing,
        cost,
        equal_paths: br.equal_paths,
      })
    } else if cost == existing.cost {
      table.routes = replace_exact(table.routes, {
        ..existing,
        equal_paths: merge_route_paths(existing.equal_paths, br.equal_paths),
      })
    }
  } else {
    let candidate : ParsedRoute = {
      destination_kind: kind,
      destination_id: destination,
      mask,
      path_type: InterArea,
      cost,
      type2_cost: 0,
      area_id: area.area_id,
      advertising_router: lsa.header.advertising_router,
      equal_paths: br.equal_paths.map(fn(path) {
        {
          next_hop: path.next_hop,
          advertising_router: lsa.header.advertising_router,
          area_id: area.area_id,
        }
      }),
      lsa_origin: lsa.header.key(),
    }
    table.routes = merge_at(table.routes, candidate, table.rfc1583_compatible)
  }
}

///|

///|
/// AS-external-LSAs are AS-scoped. De-duplicate identical instances that appear
/// in multiple attached-area snapshots before computing paths.
fn unique_externals(table : RouteTable) -> Array[@lsa.Lsa] {
  let out : Array[@lsa.Lsa] = []
  for area in table.areas {
    for lsa in area.externals {
      if lsa.body is @lsa.LsaBody::AsExternal(_) {
        let key = lsa.header.key()
        let mut present = false
        for seen in out {
          if seen.header.key() == key {
            present = true
          }
        }
        if !present {
          out.push(lsa)
        }
      }
    }
  }
  out
}

///|
fn install_externals(
  table : RouteTable,
  only : Int64?,
  only_mask : Int64?,
) -> Unit {
  let base : Array[ParsedRoute] = []
  for route in table.routes {
    if route.path_type == IntraArea || route.path_type == InterArea {
      base.push(route)
    }
  }
  if only is None {
    table.routes = base
  }
  for lsa in unique_externals(table) {
    let body = match lsa.body {
      @lsa.LsaBody::AsExternal(value) => value
      _ => continue
    }
    let destination = lsa.header.link_state_id & body.network_mask
    if (match only {
        Some(value) =>
          value != destination || body.network_mask != only_mask.unwrap_or(0)
        None => false
      }) {
      continue
    }
    install_one_external(table, lsa, body)
  }
}

///|
fn install_one_external(
  table : RouteTable,
  lsa : @lsa.Lsa,
  body : @lsa.AsExternalLsa,
) -> Unit {
  table.external_examined = table.external_examined + 1
  if !usable(lsa, table.root, body.metric) {
    return
  }
  let asbrs : Array[ParsedRoute] = []
  for route in table.routes {
    if route.destination_kind == RouteRouter &&
      route.destination_id == lsa.header.advertising_router {
      asbrs.push(route)
    }
  }
  if asbrs.length() == 0 {
    return
  }
  let destination = lsa.header.link_state_id & body.network_mask
  let forward = if body.forwarding_address == 0 {
    match preferred_asbr(asbrs, table.rfc1583_compatible) {
      Some(value) => value
      None => return
    }
  } else {
    match lookup_longest(table.routes, body.forwarding_address) {
      Some(value) => value
      None => return
    }
  }
  if forward.path_type != IntraArea && forward.path_type != InterArea {
    return
  }
  let candidate : ParsedRoute = {
    destination_kind: RouteNetwork,
    destination_id: destination,
    mask: body.network_mask,
    path_type: if body.e_bit {
      Type2External
    } else {
      Type1External
    },
    cost: if body.e_bit {
      forward.cost
    } else {
      forward.cost + body.metric
    },
    type2_cost: if body.e_bit {
      body.metric
    } else {
      0
    },
    area_id: forward.area_id,
    advertising_router: lsa.header.advertising_router,
    equal_paths: forward.equal_paths.map(fn(path) {
      {
        next_hop: path.next_hop,
        advertising_router: lsa.header.advertising_router,
        area_id: path.area_id,
      }
    }),
    lsa_origin: lsa.header.key(),
  }
  table.routes = merge_at(table.routes, candidate, table.rfc1583_compatible)
}

///|
fn lookup_longest(routes : Array[ParsedRoute], address : Int64) -> ParsedRoute? {
  let mut best : ParsedRoute? = None
  for route in routes {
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
    areas,
    rfc1583_compatible: compatible,
    routes: [],
    internal: [],
    dijkstra_runs: 0,
    summary_examined: 0,
    external_examined: 0,
    incremental_action: "full",
  }
  for area in areas {
    let spf = compute_spf(area.db, root, interface_of)
    table.dijkstra_runs = table.dijkstra_runs + 1
    for route in spf.routes {
      table.routes = merge_at(
        table.routes,
        route_advertising_router_from_spf(route, area.area_id),
        compatible,
      )
    }
  }
  table.internal = clone_routes(table.routes)
  install_summaries(table)
  // Summary-derived router entries participate in external path selection, so
  // keep them visible to the ASBR/forwarding-address lookups.
  for route in table.routes {
    if route.destination_kind == RouteRouter {
      table.internal = merge_at(table.internal, route, compatible)
    }
  }
  install_externals(table, None, None)
  table.routes = ordered_routes(table.routes)
  table
}

///|
/// RFC 2328 16.5 case 1: only the destination's summary and external
/// dependencies are recalculated; the existing area trees are reused.
pub fn RouteTable::incremental_summary(
  self : RouteTable,
  changed : @lsa.Lsa,
  area_id : Int64,
) -> Unit {
  let (kind, destination, mask, _) = match summary_fields(changed) {
    Some(value) => value
    None => return
  }
  let old = lookup_exact(self.routes, kind, destination, mask)
  let retained : Array[ParsedRoute] = []
  for route in self.routes {
    if !same_key_values(route, kind, destination, mask) ||
      route.path_type != InterArea {
      retained.push(route)
    }
  }
  self.routes = retained
  if area_id == 0 || !transit_abr(self.areas, self.root) {
    install_incremental_summaries(self, destination)
  } else {
    install_incremental_summaries(self, destination)
  }
  let after = lookup_exact(self.routes, kind, destination, mask)
  let forwarding = external_forwarding_changed(
    self,
    old,
    after,
    changed.header.ls_type == @lsa.LsaType::SummaryAsbr,
  )
  if forwarding || after is None {
    install_externals(self, None, None)
  } else {
    self.incremental_action = "summary_destination_only"
  }
  self.routes = ordered_routes(self.routes)
}

///|
pub fn RouteTable::incremental_external(
  self : RouteTable,
  changed : @lsa.Lsa,
) -> Unit {
  let body = match changed.body {
    @lsa.LsaBody::AsExternal(value) => value
    _ => return
  }
  let destination = changed.header.link_state_id & body.network_mask
  let retained : Array[ParsedRoute] = []
  for route in self.routes {
    if !same_key_values(route, RouteNetwork, destination, body.network_mask) ||
      route.path_type == IntraArea ||
      route.path_type == InterArea {
      retained.push(route)
    }
  }
  self.routes = retained
  install_externals(self, Some(destination), Some(body.network_mask))
  self.incremental_action = "external_destination_only"
  self.routes = ordered_routes(self.routes)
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

///|
/// True when the summary change can affect an AS-external path: the change
/// touches a Type-4 (ASBR) summary, or the destination previously used as a
/// forwarding address disappeared.
fn external_forwarding_changed(
  table : RouteTable,
  before : ParsedRoute?,
  after : ParsedRoute?,
  changed_is_type4 : Bool,
) -> Bool {
  let destination_lost = before is Some(_) && after is None
  if !(changed_is_type4 || destination_lost) {
    return false
  }
  if destination_lost {
    return true
  }
  for area in table.areas {
    for lsa in area.externals {
      match lsa.body {
        @lsa.LsaBody::AsExternal(body) =>
          if body.forwarding_address == lsa.header.advertising_router {
            return true
          }
        _ => ()
      }
    }
  }
  false
}
