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
/// 16.1.1). `next_router` is zero for a directly attached network or a
/// point-to-point hop. A local, nonzero forwarding address can be the peer.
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
/// A stage 1 router or transit network. Stage 2 adds routes for stubs,
/// leaving the vertex list unchanged.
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
    if !result.contains(path) {
      result.push(path)
    }
  }
  for path in right {
    if !result.contains(path) {
      result.push(path)
    }
  }
  sort_route_paths(result)
}

///|
pub fn sort_route_paths(paths : Array[RoutePath]) -> Array[RoutePath] {
  let result = paths.copy()
  result.sort_by(fn(left, right) {
    let order = compare_hops(left.next_hop, right.next_hop)
    if order != 0 {
      order
    } else if left.advertising_router != right.advertising_router {
      left.advertising_router.compare(right.advertising_router)
    } else {
      left.area_id.compare(right.area_id)
    }
  })
  result
}

///|
fn compare_hops(left : NextHop, right : NextHop) -> Int32 {
  if left.interface != right.interface {
    left.interface.compare(right.interface)
  } else {
    left.next_router.compare(right.next_router)
  }
}

///|
fn sort_next_hops(hops : Array[NextHop]) -> Array[NextHop] {
  let copy = hops.copy()
  copy.sort_by(compare_hops)
  copy
}
