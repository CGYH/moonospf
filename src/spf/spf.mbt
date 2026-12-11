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
fn candidate_index(
  candidates : Array[Candidate],
  kind : VertexKind,
  id : Int64,
) -> Int32? {
  for index in 0..<candidates.length() {
    if candidates[index].kind == kind && candidates[index].id == id {
      return Some(index)
    }
  }
  None
}

///|
fn candidate_for(
  candidates : Array[Candidate],
  kind : VertexKind,
  id : Int64,
) -> Candidate raise @bytes.OspfError {
  match candidate_index(candidates, kind, id) {
    Some(index) => candidates[index]
    None => raise @bytes.InvalidValue("spf.vertex", "missing candidate entry")
  }
}

///|
fn ensure_candidate(
  candidates : Array[Candidate],
  kind : VertexKind,
  id : Int64,
) -> Unit {
  match candidate_index(candidates, kind, id) {
    Some(_) => ()
    None =>
      candidates.push({ kind, id, distance: -1, next_hops: [], on_tree: false, })
  }
}

///|
fn set_candidate(candidates : Array[Candidate], value : Candidate) -> Unit {
  match candidate_index(candidates, value.kind, value.id) {
    Some(index) => candidates.set(index, value)
    None => candidates.push(value)
  }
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
/// next hop calculation (16.1.1) should report. P0 keeps this as a lookup over
/// the root's own router-LSA links; callers that only need costs can pass a
/// function returning 0.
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
  ensure_candidate(candidates, RouterVertex, root)
  let root_entry = candidate_for(candidates, RouterVertex, root)
  root_entry.distance = 0
  set_candidate(candidates, root_entry)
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
    // Mark on tree.
    let chosen_entry = candidate_for(candidates, chosen.kind, chosen.id)
    chosen_entry.on_tree = true
    set_candidate(candidates, chosen_entry)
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
          // Patch the vertex record with the router bits.
          for index in 0..<vertices.length() {
            if vertices[index].kind == RouterVertex &&
              vertices[index].id == chosen.id {
              vertices.set(index, {
                kind: vertices[index].kind,
                id: vertices[index].id,
                distance: vertices[index].distance,
                next_hops: vertices[index].next_hops,
                v_bit: router.v_bit,
                e_bit: router.e_bit,
                b_bit: router.b_bit,
              })
            }
          }
          for link in router.links {
            if link.kind == @lsa.RouterLinkKind::StubNetwork ||
              link.kind == @lsa.RouterLinkKind::VirtualLink {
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
              lookup_network(db, link.link_id)
            }
            let neighbor_lsa = match neighbor_lsa {
              Some(value) => value
              None => continue
            }
            // (b) The neighbor must point back at V.
            if !has_back_link(neighbor_lsa, chosen.id, neighbor_kind) {
              continue
            }
            ensure_candidate(candidates, neighbor_kind, link.link_id)
            let neighbor_entry = candidate_for(
              candidates,
              neighbor_kind,
              link.link_id,
            )
            if neighbor_entry.on_tree {
              continue
            }
            let new_distance = chosen.distance + link.metric
            let hops = next_hop_for(
              chosen,
              neighbor_kind,
              link.link_id,
              root,
              root_links,
              interface_of,
              db,
            )
            if neighbor_entry.distance < 0 ||
              new_distance < neighbor_entry.distance {
              neighbor_entry.distance = new_distance
              neighbor_entry.next_hops = hops
              set_candidate(candidates, neighbor_entry)
            } else if new_distance == neighbor_entry.distance {
              for hop in hops {
                if !has_hop(neighbor_entry.next_hops, hop) {
                  neighbor_entry.next_hops.push(hop)
                }
              }
              set_candidate(candidates, neighbor_entry)
            }
          }
        }
      }
    } else {
      match lookup_network(db, chosen.id) {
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
            if attached == chosen.id {
              continue
            }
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
                ensure_candidate(candidates, RouterVertex, attached)
                let neighbor_entry = candidate_for(
                  candidates,
                  RouterVertex,
                  attached,
                )
                if neighbor_entry.on_tree {
                  continue
                }
                let new_distance = chosen.distance // network-to-router cost is zero
                let hops = next_hop_for(
                  chosen,
                  RouterVertex,
                  attached,
                  root,
                  root_links,
                  interface_of,
                  db,
                )
                if neighbor_entry.distance < 0 ||
                  new_distance < neighbor_entry.distance {
                  neighbor_entry.distance = new_distance
                  neighbor_entry.next_hops = hops
                  set_candidate(candidates, neighbor_entry)
                } else if new_distance == neighbor_entry.distance {
                  for hop in hops {
                    if !has_hop(neighbor_entry.next_hops, hop) {
                      neighbor_entry.next_hops.push(hop)
                    }
                  }
                  set_candidate(candidates, neighbor_entry)
                }
              }
            }
          }
        }
      }
    }
  }
  // Stage 2: stub networks, attached to every reachable router vertex.
  let stub_routes : Array[SpfRoute] = []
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
          let cost = vertex.distance + link.metric
          let hops = if vertex.id == root {
            [{ interface: link.link_data, next_router: 0, }]
          } else {
            next_hops_for_stub(vertex, root, root_links, interface_of)
          }
          let existing = find_stub(stub_routes, destination)
          match existing {
            None =>
              stub_routes.push({
                destination_kind: RouteNetwork,
                destination_id: destination,
                mask: link.link_data,
                cost,
                next_hops: sort_next_hops(hops),
                lsa_origin: lsa.header.key(),
                equal_paths: route_paths(hops, lsa.header.advertising_router, 0),
              })
            Some(index) =>
              if cost < stub_routes[index].cost {
                stub_routes.set(index, {
                  destination_kind: RouteNetwork,
                  destination_id: destination,
                  mask: link.link_data,
                  cost,
                  next_hops: sort_next_hops(hops),
                  lsa_origin: lsa.header.key(),
                  equal_paths: route_paths(
                    hops,
                    lsa.header.advertising_router,
                    0,
                  ),
                })
              } else if cost == stub_routes[index].cost {
                for hop in hops {
                  if !has_hop(stub_routes[index].next_hops, hop) {
                    stub_routes[index] = {
                      destination_kind: stub_routes[index].destination_kind,
                      destination_id: stub_routes[index].destination_id,
                      mask: stub_routes[index].mask,
                      cost: stub_routes[index].cost,
                      next_hops: sort_next_hops(
                        add_hop(stub_routes[index].next_hops, hop),
                      ),
                      lsa_origin: stub_routes[index].lsa_origin,
                      equal_paths: merge_route_paths(
                        stub_routes[index].equal_paths,
                        route_paths([hop], lsa.header.advertising_router, 0),
                      ),
                    }
                  }
                }
              }
          }
        }
      }
    }
  }
  let routes = build_routes(db, root, vertices, stub_routes)
  { root, vertices: sort_vertices(vertices), routes, transit_capability, }
}

///|
fn has_back_link(
  lsa : @lsa.Lsa,
  from : Int64,
  neighbor_kind : VertexKind,
) -> Bool {
  // `neighbor_kind` identifies the LSA we are looking at (the candidate
  // neighbor), while `from` is the vertex we are expanding. RFC 2328 16.1 step
  // 2(b) requires the neighbor's LSA to have a link back to `from`.
  let is_router_lsa = match lsa.body {
    @lsa.LsaBody::Router(_) => true
    _ => false
  }
  if is_router_lsa {
    let router = match lsa.body {
      @lsa.LsaBody::Router(value) => value
      _ => abort("unreachable")
    }
    if neighbor_kind == RouterVertex {
      // router -> router: the peer needs a point-to-point link back to us.
      for link in router.links {
        if link.kind == @lsa.RouterLinkKind::PointToPoint &&
          link.link_id == from {
          return true
        }
      }
      false
    } else {
      // network -> router: the router needs a transit link to the network whose
      // Link State ID is `from`.
      router_links_to_network(router, from)
    }
  } else {
    match lsa.body {
      @lsa.LsaBody::Network(network) =>
        if neighbor_kind == NetworkVertex {
          // router -> network: the network must list the router as attached.
          network.attached_routers.contains(from)
        } else {
          false
        }
      _ => false
    }
  }
}

///|

///|
/// Network-LSAs are keyed by (type, Link State ID, Advertising Router), but the
/// router-LSA link only carries the Link State ID (the DR interface address),
/// so the lookup by identity alone is done here.
fn lookup_network(db : @lsdb.Lsdb, link_state_id : Int64) -> @lsa.Lsa? {
  for lsa in db.sorted_entries() {
    if lsa.header.ls_type == @lsa.LsaType::Network &&
      lsa.header.link_state_id == link_state_id &&
      lsa_usable_for_spf(lsa) {
      return Some(lsa)
    }
  }
  None
}

///|
fn lsa_usable_for_spf(lsa : @lsa.Lsa) -> Bool {
  @lsdb.lsa_usable(lsa)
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
fn has_hop(hops : Array[NextHop], hop : NextHop) -> Bool {
  for existing in hops {
    if existing.interface == hop.interface &&
      existing.next_router == hop.next_router {
      return true
    }
  }
  false
}

///|
fn add_hop(hops : Array[NextHop], hop : NextHop) -> Array[NextHop] {
  let result : Array[NextHop] = []
  for existing in hops {
    result.push(existing)
  }
  result.push(hop)
  result
}

///|
fn find_stub(routes : Array[SpfRoute], destination : Int64) -> Int32? {
  for index in 0..<routes.length() {
    if routes[index].destination_id == destination {
      return Some(index)
    }
  }
  None
}

///|
/// RFC 2328 16.1.1 next hop calculation, P0 subset:
/// - if the parent is the root and the root link is point-to-point or a transit
///   network, the outgoing interface is that link's interface address;
/// - if the parent is not the root, inherit the parent's next hops, replacing a
///   zero next-router placeholder with this router's interface address.
fn next_hop_for(
  parent : Candidate,
  child_kind : VertexKind,
  child_id : Int64,
  root : Int64,
  root_links : Array[@lsa.RouterLink],
  interface_of : (Int64, Int64) -> Int64,
  db : @lsdb.Lsdb,
) -> Array[NextHop] {
  let hops : Array[NextHop] = []
  if parent.kind == RouterVertex && parent.id == root {
    for link in root_links {
      if link.link_id == child_id &&
        (
          link.kind == @lsa.RouterLinkKind::PointToPoint ||
          link.kind == @lsa.RouterLinkKind::TransitNetwork
        ) {
        hops.push({
          interface: if link.link_data != 0 {
            link.link_data
          } else {
            interface_of(root, child_id)
          },
          next_router: 0,
        })
      }
    }
    if hops.length() == 0 {
      hops.push({ interface: interface_of(root, child_id), next_router: 0, })
    }
    hops
  } else if parent.kind == NetworkVertex &&
    child_kind == RouterVertex &&
    links_to_transit(root_links, parent.id) {
    let child_routers : Array[@lsa.RouterLink] = match
      db.lookup_usable(1, child_id, child_id) {
      Some(lsa) =>
        match lsa.body {
          @lsa.LsaBody::Router(router) => router.links
          _ => []
        }
      None => []
    }
    for hop in parent.next_hops {
      let mut found = false
      for link in child_routers {
        if link.kind == @lsa.RouterLinkKind::TransitNetwork &&
          link.link_id == parent.id {
          hops.push({ interface: hop.interface, next_router: link.link_data, })
          found = true
        }
      }
      if !found {
        hops.push(hop)
      }
    }
    hops
  } else {
    for hop in parent.next_hops {
      hops.push(hop)
    }
    if hops.length() == 0 {
      hops.push({ interface: interface_of(root, child_id), next_router: 0, })
    }
    hops
  }
}

///|
fn links_to_transit(links : Array[@lsa.RouterLink], network : Int64) -> Bool {
  for link in links {
    if link.kind == @lsa.RouterLinkKind::TransitNetwork &&
      link.link_id == network {
      return true
    }
  }
  false
}

///|
/// Next hops for a stub network: stub links live on a router vertex, so the
/// next hop is either the router's own interface (when the router is the root)
/// or the inherited next hop of that router.
fn next_hops_for_stub(
  vertex : SpfVertex,
  root : Int64,
  root_links : Array[@lsa.RouterLink],
  interface_of : (Int64, Int64) -> Int64,
) -> Array[NextHop] {
  let hops : Array[NextHop] = []
  if vertex.id == root {
    // The destination is the masked network, not the interface address.
    // Select only the root link(s) describing this particular stub network.
    for link in root_links {
      if link.kind == @lsa.RouterLinkKind::StubNetwork &&
        link.link_id == interface_of(root, vertex.id) {
        hops.push({ interface: link.link_data, next_router: 0, })
      }
    }
    if hops.length() == 0 {
      hops.push({ interface: interface_of(root, vertex.id), next_router: 0, })
    }
    hops
  } else {
    for hop in vertex.next_hops {
      hops.push(hop)
    }
    hops
  }
}

///|
fn build_routes(
  db : @lsdb.Lsdb,
  root : Int64,
  vertices : Array[SpfVertex],
  stub_routes : Array[SpfRoute],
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
        let origin = lookup_network(db, vertex.id)
        match origin {
          Some(lsa) => {
            let mask = match lsa.body {
              @lsa.LsaBody::Network(network) => network.network_mask
              _ => 0L
            }
            routes.push({
              destination_kind: RouteNetwork,
              destination_id: vertex.id & mask,
              mask,
              cost: vertex.distance,
              next_hops: sort_next_hops(vertex.next_hops),
              lsa_origin: lsa.header.key(),
              equal_paths: route_paths(vertex.next_hops, vertex.id, 0),
            })
          }
          None => ()
        }
      }
    }
  }
  for stub in stub_routes {
    routes.push(stub)
  }
  sort_routes(routes)
  routes
}

///|
fn sort_vertices(vertices : Array[SpfVertex]) -> Array[SpfVertex] {
  let copy : Array[SpfVertex] = []
  for vertex in vertices {
    copy.push(vertex)
  }
  for i in 1..<copy.length() {
    let mut j = i
    while j > 0 && vertex_before(copy[j], copy[j - 1]) {
      let tmp = copy[j - 1]
      copy.set(j - 1, copy[j])
      copy.set(j, tmp)
      j = j - 1
    }
  }
  copy
}

///|
/// Deterministic vertex order: by distance from the root, then network before
/// router (the 16.1 tie-break), then by vertex ID.
fn vertex_before(left : SpfVertex, right : SpfVertex) -> Bool {
  if left.distance != right.distance {
    left.distance < right.distance
  } else if left.kind.rank() != right.kind.rank() {
    left.kind.rank() < right.kind.rank()
  } else {
    left.id < right.id
  }
}

///|
fn sort_routes(routes : Array[SpfRoute]) -> Unit {
  for i in 1..<routes.length() {
    let mut j = i
    while j > 0 &&
          (
            routes[j - 1].destination_kind.name() >
            routes[j].destination_kind.name() ||
            (
              routes[j - 1].destination_kind.name() ==
              routes[j].destination_kind.name() &&
              routes[j - 1].destination_id > routes[j].destination_id
            )
          ) {
      let tmp = routes[j - 1]
      routes.set(j - 1, routes[j])
      routes.set(j, tmp)
      j = j - 1
    }
  }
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
