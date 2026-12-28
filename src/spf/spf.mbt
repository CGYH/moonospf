///|
/// Internal candidate entry for the O(V^2) Dijkstra scan.
///
/// `distance` -1 means "not on the candidate list yet"; the scan skips those.
priv struct Candidate {
  kind : VertexKind
  id : Int64
  mut distance : Int32
  mut next_hops : Array[NextHop]
  mut on_tree : Bool
}

///|
fn candidate_for(
  candidates : Array[Candidate],
  kind : VertexKind,
  id : Int64,
) -> Candidate {
  for entry in candidates {
    if entry.kind == kind && entry.id == id {
      return entry
    }
  }
  let entry : Candidate = {
    kind,
    id,
    distance: -1,
    next_hops: [],
    on_tree: false,
  }
  candidates.push(entry)
  entry
}

///|
/// Both router and network expansions update the same mutable candidate.
/// Each caller supplies a fresh hop array, never a predecessor's mutable array.
fn Candidate::relax(
  self : Candidate,
  distance : Int32,
  hops : Array[NextHop],
) -> Unit {
  if self.distance < 0 || distance < self.distance {
    self.distance = distance
    self.next_hops = hops
  } else if distance == self.distance {
    for hop in hops {
      if !self.next_hops.contains(hop) {
        self.next_hops.push(hop)
      }
    }
  }
}

///|
/// LSInfinity applies to the advertised 24-bit field, not to a path sum.
/// Ignore paths whose cost cannot be represented by this API's Int32.
fn path_cost(base : Int32, metric : Int32) -> Int32? {
  if metric < 0 || base < 0 || base > 0x7fffffff - metric {
    None
  } else {
    Some(base + metric)
  }
}

///|
fn valid_network_mask(mask : Int64) -> Bool {
  if mask < 0 || mask > 0xffffffffL {
    return false
  }
  let host = 0xffffffffL - mask
  (host & (host + 1L)) == 0
}

///|
/// Computes the intra-area shortest-path tree for one area.
///
/// The algorithm follows RFC 2328 16.1 in two stages: stage 1 runs Dijkstra over
/// transit vertices (routers and transit networks only), stage 2 attaches stub
/// networks. Ties are broken by preferring network vertices over router
/// vertices, exactly as the section requires so that equal-cost paths are all
/// discovered.
///
/// `interface_of` maps a router link to the outgoing interface address that the
/// next hop calculation (16.1.1) should report. Called with (root, link ID)
/// for a local stub (whose link data is a mask) or a link without an address.
/// Return zero when the outgoing interface is unknown.
pub fn compute_spf(
  db : @lsdb.Lsdb,
  root : Int64,
  interface_of : (Int64, Int64) -> Int64,
) -> SpfResult raise @bytes.OspfError {
  let root_lsa = match db.lookup_usable(1, root, root) {
    Some(lsa) => lsa
    None =>
      raise @bytes.InvalidValue("spf.root", "no usable router-LSA for the root")
  }
  let root_links = match root_lsa.body {
    @lsa.LsaBody::Router(router) => router.links
    _ => raise @bytes.InvalidValue("spf.root", "root LSA is not a router-LSA")
  }
  let candidates : Array[Candidate] = []
  let networks = network_index_by_id(db)
  let root_entry = candidate_for(candidates, RouterVertex, root)
  root_entry.distance = 0
  let mut transit_capability = false
  let vertices : Array[SpfVertex] = []
  // Stage 1: transit vertices.
  while true {
    // Pick the closest candidate not yet on the tree. Network vertices win ties.
    let mut best : Candidate? = None
    for candidate in candidates {
      if candidate.on_tree || candidate.distance < 0 {
        continue
      }
      match best {
        None => best = Some(candidate)
        Some(current) =>
          if closer_than(candidate, current) {
            best = Some(candidate)
          }
      }
    }
    let chosen = match best {
      None => break
      Some(value) => value
    }
    chosen.on_tree = true
    vertices.push({
      kind: chosen.kind,
      id: chosen.id,
      distance: chosen.distance,
      next_hops: sort_next_hops(chosen.next_hops),
      v_bit: false,
      e_bit: false,
      b_bit: false,
    })
    if chosen.kind == RouterVertex {
      match db.lookup_usable(1, chosen.id, chosen.id) {
        None => ()
        Some(lsa) => {
          let router = match lsa.body {
            @lsa.LsaBody::Router(value) => value
            _ =>
              raise @bytes.InvalidValue(
                "spf.lsa", "type 1 LSA with non-router body",
              )
          }
          if router.v_bit {
            transit_capability = true
          }
          let last = vertices.length() - 1
          vertices[last] = {
            ..vertices[last],
            v_bit: router.v_bit,
            e_bit: router.e_bit,
            b_bit: router.b_bit,
          }
          for link in router.links {
            if link.kind == VirtualLink {
              continue
            }
            if link.metric < 0 ||
              link.metric > 65535 ||
              (link.metric == 0 && link.kind != StubNetwork) {
              raise @bytes.InvalidValue(
                "spf.metric", "expected 1..65535 or a zero-cost stub",
              )
            }
            if link.kind == StubNetwork {
              if !valid_network_mask(link.link_data) {
                raise @bytes.InvalidValue(
                  "spf.stub_mask", "expected a contiguous IPv4 mask",
                )
              }
              continue
            }
            let neighbor_kind = if link.kind ==
              @lsa.RouterLinkKind::PointToPoint {
              RouterVertex
            } else {
              NetworkVertex
            }
            let neighbor_lsa = if neighbor_kind == RouterVertex {
              db.lookup_usable(1, link.link_id, link.link_id)
            } else {
              networks.get(link.link_id)
            }
            let neighbor_lsa = match neighbor_lsa {
              Some(value) => value
              None => continue
            }
            // (b) The neighbor must point back at V.
            if !has_back_link(neighbor_lsa, chosen.id, neighbor_kind) {
              continue
            }
            let neighbor_entry = candidate_for(
              candidates,
              neighbor_kind,
              link.link_id,
            )
            if neighbor_entry.on_tree {
              continue
            }
            let new_distance = match path_cost(chosen.distance, link.metric) {
              Some(value) => value
              None => continue
            }
            // Only the edge being relaxed contributes a directly attached
            // interface. A second, more expensive edge is not an ECMP path.
            let hops = if chosen.id == root {
              let address = if link.link_data == 0 {
                interface_of(root, link.link_id)
              } else {
                link.link_data
              }
              [{ interface: address, next_router: 0L, }]
            } else {
              chosen.next_hops.copy()
            }
            neighbor_entry.relax(new_distance, hops)
          }
        }
      }
    } else {
      match networks.get(chosen.id) {
        None => ()
        Some(lsa) => {
          let network = match lsa.body {
            @lsa.LsaBody::Network(value) => value
            _ =>
              raise @bytes.InvalidValue(
                "spf.lsa", "type 2 LSA with non-network body",
              )
          }
          for attached in network.attached_routers {
            match db.lookup_usable(1, attached, attached) {
              None => ()
              Some(router_lsa) => {
                let router = match router_lsa.body {
                  @lsa.LsaBody::Router(value) => value
                  _ =>
                    raise @bytes.InvalidValue(
                      "spf.lsa", "type 1 LSA with non-router body",
                    )
                }
                if !router_links_to_network(router, chosen.id) {
                  continue
                }
                let neighbor_entry = candidate_for(
                  candidates,
                  RouterVertex,
                  attached,
                )
                if neighbor_entry.on_tree {
                  continue
                }
                let new_distance = chosen.distance // network-to-router cost is zero
                let hops = broadcast_hops(
                  chosen, router, root_links, root, interface_of,
                )
                neighbor_entry.relax(new_distance, hops)
              }
            }
          }
        }
      }
    }
  }
  // Stage 2: stub networks, attached to every reachable router vertex.
  let routes = build_routes(db, networks, root, vertices)
  for vertex in vertices {
    if vertex.kind != RouterVertex {
      continue
    }
    match db.lookup_usable(1, vertex.id, vertex.id) {
      None => ()
      Some(lsa) => {
        let router = match lsa.body {
          @lsa.LsaBody::Router(value) => value
          _ =>
            raise @bytes.InvalidValue(
              "spf.lsa", "type 1 LSA with non-router body",
            )
        }
        for link in router.links {
          if link.kind != @lsa.RouterLinkKind::StubNetwork {
            continue
          }
          let destination = link.link_id & link.link_data
          let cost = match path_cost(vertex.distance, link.metric) {
            Some(value) => value
            None => continue
          }
          let hops = if vertex.id == root {
            [{ interface: interface_of(root, link.link_id), next_router: 0L, }]
          } else {
            vertex.next_hops
          }
          install_stub(routes, {
            destination_kind: RouteNetwork,
            destination_id: destination,
            mask: link.link_data,
            cost,
            next_hops: sort_next_hops(hops),
            lsa_origin: lsa.header.key(),
            equal_paths: route_paths(hops, lsa.header.advertising_router, 0),
          })
        }
      }
    }
  }
  sort_routes(routes)
  // Dijkstra already settled these in (distance, kind rank, ID) order.
  // Only network-to-router edges have zero cost, preserving the tie break.
  { root, vertices, routes, transit_capability, }
}

///|
fn has_back_link(
  lsa : @lsa.Lsa,
  from : Int64,
  neighbor_kind : VertexKind,
) -> Bool {
  match lsa.body {
    @lsa.LsaBody::Router(router) => {
      for link in router.links {
        if neighbor_kind == RouterVertex &&
          link.kind == PointToPoint &&
          link.link_id == from {
          return true
        }
      }
      false
    }
    @lsa.LsaBody::Network(network) =>
      neighbor_kind == NetworkVertex && network.attached_routers.contains(from)
    _ => false
  }
}

///|
/// RFC 2328 footnote 14 requires the DR's address alone to identify a
/// Network-LSA. Build that index once per area, excluding expired instances.
fn network_index_by_id(
  db : @lsdb.Lsdb,
) -> Map[Int64, @lsa.Lsa] raise @bytes.OspfError {
  let networks : Map[Int64, @lsa.Lsa] = Map([])
  for lsa in db.entries {
    if lsa.header.ls_type != Network || !@lsdb.lsa_usable(lsa) {
      continue
    }
    let id = lsa.header.link_state_id
    if networks.contains(id) {
      raise @bytes.InvalidValue(
        "spf.network_id",
        "ambiguous live Network-LSAs for " + @bytes.dotted_quad(id),
      )
    }
    guard lsa.body is @lsa.LsaBody::Network(body) else {
      raise @bytes.InvalidValue("spf.lsa", "type 2 LSA with non-network body")
    }
    if !valid_network_mask(body.network_mask) {
      raise @bytes.InvalidValue(
        "spf.network_mask", "expected a contiguous IPv4 mask",
      )
    }
    networks[id] = lsa
  }
  networks
}

///|
fn router_links_to_network(router : @lsa.RouterLsa, network : Int64) -> Bool {
  for link in router.links {
    if link.kind == @lsa.RouterLinkKind::TransitNetwork &&
      link.link_id == network {
      return true
    }
  }
  false
}

///|
fn network_index(
  routes : Array[SpfRoute],
  destination : Int64,
  mask : Int64,
) -> Int32? {
  for index in 0..<routes.length() {
    let route = routes[index]
    if route.destination_kind == RouteNetwork &&
      route.destination_id == destination &&
      route.mask == mask {
      return Some(index)
    }
  }
  None
}

///|
/// Compare a stub with both transit and stub routes. A hop can be shared by
/// two advertising routers, so merge complete path tuples independently.
fn install_stub(routes : Array[SpfRoute], candidate : SpfRoute) -> Unit {
  let index = match
    network_index(routes, candidate.destination_id, candidate.mask) {
    None => {
      routes.push(candidate)
      return
    }
    Some(i) => i
  }
  let old = routes[index]
  if candidate.cost < old.cost {
    routes[index] = candidate
  } else if candidate.cost == old.cost {
    let hops = old.next_hops.copy()
    for hop in candidate.next_hops {
      if !hops.contains(hop) {
        hops.push(hop)
      }
    }
    let origin = if old.lsa_origin.has_prefix("router|") &&
      old.advertising_router() < candidate.advertising_router() {
      candidate.lsa_origin
    } else {
      old.lsa_origin
    }
    routes[index] = {
      ..old,
      lsa_origin: origin,
      next_hops: sort_next_hops(hops),
      equal_paths: merge_route_paths(old.equal_paths, candidate.equal_paths),
    }
  }
}

///|
/// Only a network reached directly from the root supplies the peer's address.
/// Inherit any indirect paths to that same network without rewriting them.
fn broadcast_hops(
  network : Candidate,
  child : @lsa.RouterLsa,
  root_links : Array[@lsa.RouterLink],
  root : Int64,
  interface_of : (Int64, Int64) -> Int64,
) -> Array[NextHop] {
  let hops : Array[NextHop] = []
  for hop in network.next_hops {
    let mut direct = false
    for link in root_links {
      if link.kind == TransitNetwork &&
        link.link_id == network.id &&
        link.metric == network.distance {
        let address = if link.link_data == 0 {
          interface_of(root, network.id)
        } else {
          link.link_data
        }
        if address == hop.interface && hop.next_router == 0 {
          direct = true
          break
        }
      }
    }
    if !direct {
      hops.push(hop)
      continue
    }
    for link in child.links {
      if link.kind == TransitNetwork && link.link_id == network.id {
        let peer = NextHop::{
          interface: hop.interface,
          next_router: link.link_data,
        }
        if !hops.contains(peer) {
          hops.push(peer)
        }
      }
    }
  }
  hops
}

///|
fn build_routes(
  db : @lsdb.Lsdb,
  networks : Map[Int64, @lsa.Lsa],
  root : Int64,
  vertices : Array[SpfVertex],
) -> Array[SpfRoute] {
  let routes : Array[SpfRoute] = []
  for vertex in vertices {
    match vertex.kind {
      RouterVertex =>
        // Only area border routers and AS boundary routers get router entries;
        // the calculating router itself is not its own routing-table destination.
        if vertex.id != root && (vertex.b_bit || vertex.e_bit) {
          let origin = match db.lookup(1, vertex.id, vertex.id) {
            Some(lsa) => lsa.header.key()
            None => ""
          }
          routes.push({
            destination_kind: RouteRouter,
            destination_id: vertex.id,
            mask: 0,
            cost: vertex.distance,
            next_hops: sort_next_hops(vertex.next_hops),
            lsa_origin: origin,
            equal_paths: route_paths(vertex.next_hops, vertex.id, 0),
          })
        }
      NetworkVertex => {
        let origin = networks.get(vertex.id)
        match origin {
          Some(lsa) => {
            let mask = match lsa.body {
              @lsa.LsaBody::Network(network) => network.network_mask
              _ => 0L
            }
            let route : SpfRoute = {
              destination_kind: RouteNetwork,
              destination_id: vertex.id & mask,
              mask,
              cost: vertex.distance,
              next_hops: sort_next_hops(vertex.next_hops),
              lsa_origin: lsa.header.key(),
              equal_paths: route_paths(
                vertex.next_hops,
                lsa.header.advertising_router,
                0,
              ),
            }
            // Vertices arrive by distance then ID. On a tie the higher
            // network Link State ID wins (16.1 step 4).
            match network_index(routes, route.destination_id, mask) {
              None => routes.push(route)
              Some(i) => if route.cost == routes[i].cost { routes[i] = route }
            }
          }
          None => ()
        }
      }
    }
  }
  routes
}

///|
fn sort_routes(routes : Array[SpfRoute]) -> Unit {
  routes.sort_by(fn(left, right) {
    if left.destination_kind != right.destination_kind {
      if left.destination_kind == RouteRouter {
        -1
      } else {
        1
      }
    } else if left.destination_id != right.destination_id {
      left.destination_id.compare(right.destination_id)
    } else {
      right.mask.compare(left.mask)
    }
  })
}

///|
/// Orders candidates by distance, then by vertex kind (network first), then by
/// vertex ID, which makes the choice independent of insertion order.
fn closer_than(candidate : Candidate, current : Candidate) -> Bool {
  if candidate.distance != current.distance {
    candidate.distance < current.distance
  } else if candidate.kind.rank() != current.kind.rank() {
    candidate.kind.rank() < current.kind.rank()
  } else {
    candidate.id < current.id
  }
}
