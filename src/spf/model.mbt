///|
/// Vertex kinds in the shortest-path tree (RFC 2328 16.1). Network vertices must
/// be preferred over router vertices when distances tie, so the rank is part of
/// the ordering key.
#derive(Eq)
pub(all) enum VertexKind {
  RouterVertex
  NetworkVertex
}

///|
pub fn VertexKind::rank(self : VertexKind) -> Int32 {
  match self {
    NetworkVertex => 0
    RouterVertex => 1
  }
}

///|
pub fn VertexKind::name(self : VertexKind) -> String {
  match self {
    RouterVertex => "router"
    NetworkVertex => "network"
  }
}

///|
/// One next hop: the outgoing interface address plus, when the path crosses a
/// broadcast/NBMA network, the next router's interface address (RFC 2328
/// 16.1.1). `next_router` is 0 when the destination is directly attached.
#derive(Eq)
pub(all) struct NextHop {
  interface : Int64
  next_router : Int64
}

///|
#derive(Eq)
pub(all) struct RoutePath {
  next_hop : NextHop
  advertising_router : Int64
  area_id : Int64
}

///|
/// A vertex in the shortest-path tree after stage 1 (transit vertices) or after
/// stage 2 (stub networks, which have no LSA of their own).
pub(all) struct SpfVertex {
  kind : VertexKind
  id : Int64
  distance : Int32
  next_hops : Array[NextHop]
  /// Router-LSA bits, only meaningful for router vertices.
  v_bit : Bool
  e_bit : Bool
  b_bit : Bool
}

///|
#derive(Eq)
pub(all) enum RouteKind {
  RouteRouter
  RouteNetwork
}

// RFC 2328 16.5 case 1 vs case 2 entry point (implementation in model layer).

///|
pub fn RouteKind::name(self : RouteKind) -> String {
  match self {
    RouteRouter => "router"
    RouteNetwork => "network"
  }
}

///|
/// One intra-area routing table entry derived from the tree. `lsa_origin` is the
/// identity of the LSA that produced the entry, matching RFC 2328 section 11's
/// Link State Origin field. `mask` carries the destination mask for network
/// destinations (0 for router destinations).
pub(all) struct SpfRoute {
  destination_kind : RouteKind
  destination_id : Int64
  mask : Int64
  cost : Int32
  next_hops : Array[NextHop]
  lsa_origin : String
  /// RFC 2328 16.8: equal-cost alternatives preserve each next hop together
  /// with its Advertising Router and associated area; no hash iteration order.
  equal_paths : Array[RoutePath]
}

///|
pub fn SpfRoute::paths(self : SpfRoute) -> Array[RoutePath] {
  if self.equal_paths.length() > 0 {
    self.equal_paths
  } else {
    let result : Array[RoutePath] = []
    for hop in self.next_hops {
      result.push({
        next_hop: hop,
        advertising_router: self.advertising_router(),
        area_id: 0,
      })
    }
    result
  }
}

///|
pub fn SpfRoute::advertising_router(self : SpfRoute) -> Int64 {
  let text = self.lsa_origin
  let parts = text.split("|").collect()
  if parts.length() == 3 {
    @bytes.parse_dotted_quad(parts[2].to_owned()).unwrap_or(0)
  } else {
    0
  }
}

///|
pub(all) struct SpfResult {
  root : Int64
  vertices : Array[SpfVertex]
  routes : Array[SpfRoute]
  transit_capability : Bool
}

///|
/// RFC 2328 16.8 paths are complete tuples, not just a de-duplicated hop set.
pub fn route_paths(
  hops : Array[NextHop],
  advertising_router : Int64,
  area_id : Int64,
) -> Array[RoutePath] {
  let result : Array[RoutePath] = []
  for hop in sort_next_hops(hops) {
    result.push({ next_hop: hop, advertising_router, area_id, })
  }
  result
}

///|
pub fn merge_route_paths(
  left : Array[RoutePath],
  right : Array[RoutePath],
) -> Array[RoutePath] {
  let result : Array[RoutePath] = []
  for path in left {
    if !has_route_path(result, path) {
      result.push(path)
    }
  }
  for path in right {
    if !has_route_path(result, path) {
      result.push(path)
    }
  }
  sort_route_paths(result)
}

///|
fn has_route_path(paths : Array[RoutePath], path : RoutePath) -> Bool {
  for existing in paths {
    if existing.next_hop.interface == path.next_hop.interface &&
      existing.next_hop.next_router == path.next_hop.next_router &&
      existing.advertising_router == path.advertising_router &&
      existing.area_id == path.area_id {
      return true
    }
  }
  false
}

///|
pub fn sort_route_paths(paths : Array[RoutePath]) -> Array[RoutePath] {
  let result : Array[RoutePath] = []
  for path in paths {
    result.push(path)
  }
  for i in 1..<result.length() {
    let mut j = i
    while j > 0 && route_path_before(result[j], result[j - 1]) {
      let tmp = result[j - 1]
      result.set(j - 1, result[j])
      result.set(j, tmp)
      j = j - 1
    }
  }
  result
}

///|
fn route_path_before(left : RoutePath, right : RoutePath) -> Bool {
  if left.next_hop.interface != right.next_hop.interface {
    left.next_hop.interface < right.next_hop.interface
  } else if left.next_hop.next_router != right.next_hop.next_router {
    left.next_hop.next_router < right.next_hop.next_router
  } else if left.advertising_router != right.advertising_router {
    left.advertising_router < right.advertising_router
  } else {
    left.area_id < right.area_id
  }
}

///|
/// Deterministic ordering for next hops: interface first, then next router.
fn sort_next_hops(hops : Array[NextHop]) -> Array[NextHop] {
  let copy : Array[NextHop] = []
  for hop in hops {
    copy.push(hop)
  }
  for i in 1..<copy.length() {
    let mut j = i
    while j > 0 &&
          (
            copy[j - 1].interface > copy[j].interface ||
            (
              copy[j - 1].interface == copy[j].interface &&
              copy[j - 1].next_router > copy[j].next_router
            )
          ) {
      let tmp = copy[j - 1]
      copy.set(j - 1, copy[j])
      copy.set(j, tmp)
      j = j - 1
    }
  }
  copy
}
