///|
/// Check the header values used for DD / LSAck. A complete LSA encoder
/// recomputes length and checksum instead of using the caller's placeholders.
pub fn validate_wire_header(
  header : LsaHeader,
  embedded~ : Bool,
) -> Unit raise @bytes.OspfError {
  @bytes.check_uint("lsa.ls_age", header.ls_age, 3600)
  @bytes.check_uint("lsa.options", header.options, 255)
  @bytes.check_uint("lsa.ls_type", header.ls_type.code(), 255)
  @bytes.check_u32("lsa.link_state_id", header.link_state_id)
  @bytes.check_u32("lsa.advertising_router", header.advertising_router)
  @bytes.check_u32("lsa.sequence", header.sequence)
  if header.sequence == 0x80000000L {
    raise @bytes.InvalidValue("lsa.sequence", "reserved sequence")
  }
  if LsaType::from_code(header.ls_type.code()) != header.ls_type {
    raise @bytes.InvalidValue("lsa.ls_type", "known type encoded as Other")
  }
  if header.ls_type == Router &&
    header.link_state_id != header.advertising_router {
    raise @bytes.InvalidValue(
      "lsa.link_state_id", "Router-LSA must identify its advertising router",
    )
  }
  if embedded {
    @bytes.check_uint("lsa.checksum", header.checksum, 65535)
    // DD and LSAck carry only the header. The body cannot be verified,
    // but 12.1.7 rules out zero and A.4 constrains its possible length.
    if header.checksum == 0 {
      raise @bytes.InvalidValue(
        "lsa.checksum", "embedded LSA checksum must not be zero",
      )
    }
    let n = header.length
    let possible = match header.ls_type {
      Router => n == 24 || (n >= 36 && n % 4 == 0)
      Network => n >= 32 && n % 4 == 0
      SummaryIp | SummaryAsbr => n >= 28 && n % 4 == 0
      AsExternal => n >= 36 && (n - 36) % 12 == 0
      Other(_) => n >= 20
    }
    if !possible || n > 65535 {
      raise @bytes.InvalidValue(
        "lsa.length", "inconsistent with embedded LSA type",
      )
    }
  }
}

///|
/// RFC 2328 §12.4.1 permits a zero output cost only for a stub link.
fn check_link_cost(
  kind : RouterLinkKind,
  metric : Int32,
) -> Unit raise @bytes.OspfError {
  @bytes.check_uint("router.metric", metric, 65535)
  if metric == 0 && kind != StubNetwork {
    raise @bytes.InvalidValue(
      "router.metric", "non-stub link cost must be positive",
    )
  }
}

///|
/// A network-LSA names the DR and at least one fully adjacent peer (12.4.2).
/// The DR's Router ID can differ from its interface address (the LSID).
fn check_network_members(
  members : Array[Int64],
  dr : Int64,
) -> Unit raise @bytes.OspfError {
  if !members.contains(dr) || !members.any(fn(id) { id != dr }) {
    raise @bytes.InvalidValue(
      "network.attached_routers", "expected the designated router and at least one peer",
    )
  }
}

///|
fn check_tos(
  blocks : Array[Bytes],
  size : Int32,
) -> Unit raise @bytes.OspfError {
  for block in blocks {
    if block.length() != size {
      raise @bytes.InvalidValue("lsa.tos_block", "wrong block width")
    }
  }
}

///|
/// Encode a caller-built LSA without silently narrowing fields. Wire widths
/// and body tags are checked here. Bound array counts before constructing
/// the output buffer, including all optional TOS blocks. Routing policy
/// is evaluated separately.
pub fn encode_lsa_checked(lsa : Lsa) -> Bytes raise @bytes.OspfError {
  validate_wire_header(lsa.header, embedded=false)
  match (lsa.header.ls_type, lsa.body) {
    (Router, Router(router)) => {
      @bytes.check_uint("router.num_links", router.links.length(), 65535)
      let mut length = 24
      for link in router.links {
        @bytes.check_u32("router.link_id", link.link_id)
        @bytes.check_u32("router.link_data", link.link_data)
        check_link_cost(link.kind, link.metric)
        @bytes.check_uint("router.num_tos", link.tos_blocks.length(), 255)
        length = length + 12 + 4 * link.tos_blocks.length()
        @bytes.check_uint("lsa.length", length, 65535)
        check_tos(link.tos_blocks, 4)
      }
    }
    (Network, Network(network)) => {
      @bytes.check_u32("network.network_mask", network.network_mask)
      @bytes.check_uint(
        "lsa.length",
        network.attached_routers.length(),
        (65535 - 24) / 4,
      )
      check_network_members(
        network.attached_routers,
        lsa.header.advertising_router,
      )
      for router in network.attached_routers {
        @bytes.check_u32("network.attached_router", router)
      }
    }
    (SummaryIp, Summary(body)) | (SummaryAsbr, Summary(body)) => {
      if lsa.header.ls_type == SummaryAsbr && body.network_mask != 0 {
        raise @bytes.InvalidValue(
          "summary.network_mask", "Type 4 requires a zero mask",
        )
      }
      @bytes.check_u32("summary.network_mask", body.network_mask)
      @bytes.check_uint("summary.metric", body.metric, 0xffffff)
      @bytes.check_uint(
        "lsa.length",
        body.tos_blocks.length(),
        (65535 - 28) / 4,
      )
      check_tos(body.tos_blocks, 4)
    }
    (AsExternal, AsExternal(body)) => {
      @bytes.check_u32("external.network_mask", body.network_mask)
      @bytes.check_uint("external.metric", body.metric, 0xffffff)
      @bytes.check_u32("external.forwarding_address", body.forwarding_address)
      @bytes.check_u32("external.tag", body.external_route_tag)
      @bytes.check_uint(
        "lsa.length",
        body.tos_blocks.length(),
        (65535 - 36) / 12,
      )
      check_tos(body.tos_blocks, 12)
    }
    (Other(_), Unknown(raw)) =>
      @bytes.check_uint("lsa.length", raw.length(), 65535 - 20)
    _ => raise @bytes.InvalidValue("lsa.ls_type", "header and body disagree")
  }
  encode_lsa(lsa)
}
