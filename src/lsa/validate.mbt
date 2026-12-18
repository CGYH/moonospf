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
  if embedded {
    @bytes.check_uint("lsa.checksum", header.checksum, 65535)
    if header.length < 20 || header.length > 65535 {
      raise @bytes.InvalidValue("lsa.length", "expected 20..65535")
    }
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
/// and body tags are checked here. Routing policy is evaluated separately.
pub fn encode_lsa_checked(lsa : Lsa) -> Bytes raise @bytes.OspfError {
  validate_wire_header(lsa.header, embedded=false)
  match (lsa.header.ls_type, lsa.body) {
    (Router, Router(router)) => {
      @bytes.check_uint("router.num_links", router.links.length(), 65535)
      for link in router.links {
        @bytes.check_u32("router.link_id", link.link_id)
        @bytes.check_u32("router.link_data", link.link_data)
        @bytes.check_uint("router.metric", link.metric, 65535)
        @bytes.check_uint("router.num_tos", link.tos_blocks.length(), 255)
        check_tos(link.tos_blocks, 4)
      }
    }
    (Network, Network(network)) => {
      @bytes.check_u32("network.network_mask", network.network_mask)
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
      check_tos(body.tos_blocks, 4)
    }
    (AsExternal, AsExternal(body)) => {
      @bytes.check_u32("external.network_mask", body.network_mask)
      @bytes.check_uint("external.metric", body.metric, 0xffffff)
      @bytes.check_u32("external.forwarding_address", body.forwarding_address)
      @bytes.check_u32("external.tag", body.external_route_tag)
      check_tos(body.tos_blocks, 12)
    }
    (Other(code), Unknown(_)) if LsaType::from_code(code) == Other(code) => ()
    _ => raise @bytes.InvalidValue("lsa.ls_type", "header and body disagree")
  }
  let wire = encode_lsa(lsa)
  @bytes.check_uint("lsa.length", wire.length(), 65535)
  wire
}
