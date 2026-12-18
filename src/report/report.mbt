///|
/// Deterministic JSON projection for decoded packets, LSAs and SPF results.
///
/// Every value here is derived only from the input bytes; there is no clock,
/// no random identifier and no absolute path, so repeated runs over the same
/// fixture are byte-identical.
pub fn packet_json(packet : @packet.Packet) -> String {
  let header = packet.header()
  let fields : Array[(String, String)] = []
  fields.push(("type", @json.json_escape(packet.type_name())))
  fields.push(("version", header.version.to_string()))
  fields.push(("packet_length", header.packet_length.to_string()))
  fields.push(
    ("router_id", @json.json_escape(@bytes.dotted_quad(header.router_id))),
  )
  fields.push(
    ("area_id", @json.json_escape(@bytes.dotted_quad(header.area_id))),
  )
  fields.push(("checksum", "\"0x" + hex16(header.checksum) + "\""))
  fields.push(("auth_type", header.auth_type.to_string()))
  // Simple authentication carries the password itself. Keep raw bytes only
  // in the decoded packet, never in a CLI transcript or JSON report.
  let auth = if header.auth_type == 1 {
    "[redacted]"
  } else {
    @bytes.to_hex(header.authentication)
  }
  fields.push(("authentication", @json.json_escape(auth)))
  match packet {
    @packet.Packet::Hello(_, hello) => {
      fields.push(
        (
          "network_mask",
          @json.json_escape(@bytes.dotted_quad(hello.network_mask)),
        ),
      )
      fields.push(("hello_interval", hello.hello_interval.to_string()))
      fields.push(("options", hello.options.to_string()))
      fields.push(("router_priority", hello.router_priority.to_string()))
      fields.push(
        ("router_dead_interval", hello.router_dead_interval.to_string()),
      )
      fields.push(
        (
          "designated_router",
          @json.json_escape(@bytes.dotted_quad(hello.designated_router)),
        ),
      )
      fields.push(
        (
          "backup_designated_router",
          @json.json_escape(@bytes.dotted_quad(hello.backup_designated_router)),
        ),
      )
      let neighbors : Array[String] = []
      for neighbor in hello.neighbors {
        neighbors.push(@bytes.dotted_quad(neighbor))
      }
      fields.push(("neighbors", @json.json_string_array(neighbors)))
    }
    @packet.Packet::DatabaseDescription(_, dd) => {
      fields.push(("interface_mtu", dd.interface_mtu.to_string()))
      fields.push(("options", dd.options.to_string()))
      fields.push(("i_bit", if dd.i_bit { "true" } else { "false" }))
      fields.push(("m_bit", if dd.m_bit { "true" } else { "false" }))
      fields.push(("ms_bit", if dd.ms_bit { "true" } else { "false" }))
      fields.push(("dd_sequence", "\"" + dd.dd_sequence.to_string() + "\""))
      fields.push(("lsa_headers", lsa_headers_json(dd.lsa_headers)))
    }
    @packet.Packet::LinkStateRequest(_, requests) => {
      let items : Array[String] = []
      for request in requests {
        let item = "{\"ls_type\":" +
          request.ls_type.to_string() +
          ",\"link_state_id\":" +
          @json.json_escape(@bytes.dotted_quad(request.link_state_id)) +
          ",\"advertising_router\":" +
          @json.json_escape(@bytes.dotted_quad(request.advertising_router)) +
          "}"
        items.push(item)
      }
      fields.push(("requests", "[" + items.join(",") + "]"))
    }
    @packet.Packet::LinkStateUpdate(_, update) => {
      let items : Array[String] = []
      for lsa in update.lsas {
        items.push(lsa_json(lsa))
      }
      fields.push(("lsa_count", update.lsa_count.to_string()))
      fields.push(("lsas", "[" + items.join(",") + "]"))
    }
    @packet.Packet::LinkStateAck(_, headers) =>
      fields.push(("lsa_headers", lsa_headers_json(headers)))
  }
  object(fields)
}

///|
fn hex16(value : Int32) -> String {
  let digits = "0123456789abcdef"
  let out = StringBuilder()
  for shift in [12, 8, 4, 0] {
    out.write_char(digits.at((value >> shift) & 0xF).unsafe_to_char())
  }
  out.to_string()
}

///|
fn object(fields : Array[(String, String)]) -> String {
  let out = StringBuilder()
  out.write_char('{')
  for index in 0..<fields.length() {
    if index > 0 {
      out.write_char(',')
    }
    out.write_string(@json.json_escape(fields[index].0))
    out.write_char(':')
    out.write_string(fields[index].1)
  }
  out.write_char('}')
  out.to_string()
}

///|
fn lsa_headers_json(headers : Array[@lsa.LsaHeader]) -> String {
  let items : Array[String] = []
  for header in headers {
    items.push(lsa_header_json(header))
  }
  "[" + items.join(",") + "]"
}

///|
pub fn lsa_header_json(header : @lsa.LsaHeader) -> String {
  object([
    ("ls_type", @json.json_escape(header.ls_type.name())),
    ("ls_type_code", header.ls_type.code().to_string()),
    (
      "link_state_id",
      @json.json_escape(@bytes.dotted_quad(header.link_state_id)),
    ),
    (
      "advertising_router",
      @json.json_escape(@bytes.dotted_quad(header.advertising_router)),
    ),
    ("ls_age", header.ls_age.to_string()),
    ("sequence", "\"" + header.sequence.to_string() + "\""),
    ("checksum", "\"0x" + hex16(header.checksum) + "\""),
    ("length", header.length.to_string()),
  ])
}

///|
pub fn lsa_json(lsa : @lsa.Lsa) -> String {
  let body = match lsa.body {
    @lsa.LsaBody::Router(router) => {
      let links : Array[String] = []
      for link in router.links {
        links.push(
          object([
            ("link_id", @json.json_escape(@bytes.dotted_quad(link.link_id))),
            ("link_data", @json.json_escape(@bytes.dotted_quad(link.link_data))),
            ("kind", @json.json_escape(@lsa.router_link_kind_name(link.kind))),
            ("metric", link.metric.to_string()),
          ]),
        )
      }
      object([
        ("kind", "\"router\""),
        ("v_bit", if router.v_bit { "true" } else { "false" }),
        ("e_bit", if router.e_bit { "true" } else { "false" }),
        ("b_bit", if router.b_bit { "true" } else { "false" }),
        ("links", "[" + links.join(",") + "]"),
      ])
    }
    @lsa.LsaBody::Network(network) => {
      let routers : Array[String] = []
      for router in network.attached_routers {
        routers.push(@json.json_escape(@bytes.dotted_quad(router)))
      }
      object([
        ("kind", "\"network\""),
        (
          "network_mask",
          @json.json_escape(@bytes.dotted_quad(network.network_mask)),
        ),
        ("attached_routers", "[" + routers.join(",") + "]"),
      ])
    }
    @lsa.LsaBody::Summary(summary) =>
      object([
        ("kind", "\"summary\""),
        (
          "network_mask",
          @json.json_escape(@bytes.dotted_quad(summary.network_mask)),
        ),
        ("metric", summary.metric.to_string()),
      ])
    @lsa.LsaBody::AsExternal(external) =>
      object([
        ("kind", "\"as_external\""),
        (
          "network_mask",
          @json.json_escape(@bytes.dotted_quad(external.network_mask)),
        ),
        ("e_bit", if external.e_bit { "true" } else { "false" }),
        ("metric", external.metric.to_string()),
        (
          "forwarding_address",
          @json.json_escape(@bytes.dotted_quad(external.forwarding_address)),
        ),
        ("tag", "\"" + external.external_route_tag.to_string() + "\""),
      ])
    @lsa.LsaBody::Unknown(raw) =>
      object([
        ("kind", "\"unknown\""),
        ("raw_hex", @json.json_escape(@bytes.to_hex(raw))),
      ])
  }
  object([("header", lsa_header_json(lsa.header)), ("body", body)])
}

///|
/// Renders a decoded PDU as a JSON object, or a stable error envelope.
pub fn decode_result_json(
  result : Result[@packet.Packet, @bytes.OspfError],
) -> String {
  match result {
    Ok(packet) => object([("ok", "true"), ("packet", packet_json(packet))])
    Err(error) =>
      object([
        ("ok", "false"),
        (
          "error",
          object([
            ("code", @json.json_escape(error.code())),
            ("field", @json.json_escape(error.field_name())),
            ("message", @json.json_escape(error.message())),
          ]),
        ),
      ])
  }
}

///|
/// Renders an SPF result as deterministic JSON.
pub fn spf_json(result : @spf.SpfResult) -> String {
  let vertices : Array[String] = []
  for vertex in result.vertices {
    vertices.push(
      object([
        ("kind", @json.json_escape(vertex.kind.name())),
        ("id", @json.json_escape(@bytes.dotted_quad(vertex.id))),
        ("distance", vertex.distance.to_string()),
      ]),
    )
  }
  let routes : Array[String] = []
  for route in result.routes {
    routes.push(
      object([
        ("destination_kind", @json.json_escape(route.destination_kind.name())),
        (
          "destination",
          @json.json_escape(@bytes.dotted_quad(route.destination_id)),
        ),
        ("mask", @json.json_escape(@bytes.dotted_quad(route.mask))),
        ("cost", route.cost.to_string()),
        ("next_hops", next_hops_json(route.next_hops)),
        ("lsa_origin", @json.json_escape(route.lsa_origin)),
        ("equal_paths", route_paths_json(route.paths())),
      ]),
    )
  }
  object([
    ("root", @json.json_escape(@bytes.dotted_quad(result.root))),
    (
      "transit_capability",
      if result.transit_capability {
        "true"
      } else {
        "false"
      },
    ),
    ("vertices", "[" + vertices.join(",") + "]"),
    ("routes", "[" + routes.join(",") + "]"),
  ])
}

///|
fn route_paths_json(paths : Array[@spf.RoutePath]) -> String {
  let items : Array[String] = []
  for path in paths {
    items.push(
      object([
        ("next_hop", next_hops_json([path.next_hop])),
        (
          "advertising_router",
          @json.json_escape(@bytes.dotted_quad(path.advertising_router)),
        ),
        ("area_id", @json.json_escape(@bytes.dotted_quad(path.area_id))),
      ]),
    )
  }
  "[" + items.join(",") + "]"
}

///|
/// Renders a multi-area routing table as deterministic JSON. Paths preserve
/// each next hop together with its Advertising Router and associated area.
pub fn multarea_json(table : @spf.RouteTable) -> String {
  let routes : Array[String] = []
  for route in table.routes {
    routes.push(
      object([
        ("destination_kind", @json.json_escape(route.destination_kind.name())),
        (
          "destination",
          @json.json_escape(@bytes.dotted_quad(route.destination_id)),
        ),
        ("mask", @json.json_escape(@bytes.dotted_quad(route.mask))),
        ("path_type", @json.json_escape(route.path_type.name())),
        ("cost", route.cost.to_string()),
        ("type2_cost", route.type2_cost.to_string()),
        ("area_id", @json.json_escape(@bytes.dotted_quad(route.area_id))),
        ("paths", route_paths_json(route.equal_paths)),
      ]),
    )
  }
  object([
    ("root", @json.json_escape(@bytes.dotted_quad(table.root))),
    (
      "rfc1583_compatible",
      if table.rfc1583_compatible {
        "true"
      } else {
        "false"
      },
    ),
    ("routes", "[" + routes.join(",") + "]"),
  ])
}

///|
fn next_hops_json(hops : Array[@spf.NextHop]) -> String {
  let items : Array[String] = []
  for hop in hops {
    items.push(
      object([
        ("interface", @json.json_escape(@bytes.dotted_quad(hop.interface))),
        ("next_router", @json.json_escape(@bytes.dotted_quad(hop.next_router))),
      ]),
    )
  }
  "[" + items.join(",") + "]"
}

///|
/// The counters cover installation events. The table is the final snapshot.
pub fn replay_json(result : @replay.ReplayResult) -> String {
  object([
    ("packet_count", result.packet_count.to_string()),
    ("update_count", result.update_count.to_string()),
    ("installed", result.installed.to_string()),
    ("replaced", result.replaced.to_string()),
    ("duplicates", result.duplicates.to_string()),
    ("older", result.older.to_string()),
    ("table", multarea_json(result.table)),
  ])
}
