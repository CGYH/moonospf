///|
/// Options controlling decode strictness.
pub(all) struct DecodeOptions {
  /// Require the exact declared length and RFC 2328 wire structure.
  /// Lenient diagnostic decoding can ignore trailing bytes, unmodeled flag
  /// bits and inconsistent router membership. Re-encoding can then be lossy.
  strict_length : Bool
  /// Verify packet and complete LSA checksums over their declared lengths.
  verify_checksum : Bool
}

///|
pub fn DecodeOptions::strict() -> DecodeOptions {
  { strict_length: true, verify_checksum: true, }
}

///|
pub fn DecodeOptions::lenient() -> DecodeOptions {
  { strict_length: false, verify_checksum: false, }
}

///|
/// Parses the 20-byte LSA header. The body is left untouched.
pub fn decode_lsa_header(
  reader : @bytes.ByteReader,
) -> LsaHeader raise @bytes.OspfError {
  let ls_age = reader.u16("lsa.ls_age")
  let options = reader.u8("lsa.options")
  let ls_type = LsaType::from_code(reader.u8("lsa.ls_type"))
  let link_state_id = reader.u32("lsa.link_state_id")
  let advertising_router = reader.u32("lsa.advertising_router")
  let sequence = reader.u32("lsa.sequence")
  let checksum = reader.u16("lsa.checksum")
  let length = reader.u16("lsa.length")
  if ls_age > 3600 {
    raise @bytes.InvalidValue("lsa.ls_age", "must not exceed MaxAge")
  }
  if sequence == 2147483648L {
    raise @bytes.InvalidValue(
      "lsa.sequence", "0x80000000 is reserved (RFC 2328 12.1.6)",
    )
  }
  if length < 20 {
    raise @bytes.InvalidValue(
      "lsa.length",
      "must be at least 20, got " + length.to_string(),
    )
  }
  {
    ls_age,
    options,
    ls_type,
    link_state_id,
    advertising_router,
    sequence,
    checksum,
    length,
  }
}

///|
/// Decodes one complete LSA. In strict mode the declared length must equal the
/// supplied byte count; in lenient mode trailing bytes are ignored so that a
/// Link State Update can slice LSAs out of a larger buffer.
pub fn decode_lsa(
  bytes : Bytes,
  options : DecodeOptions,
) -> Lsa raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(bytes)
  let header = decode_lsa_header(reader)
  if header.length > bytes.length() {
    raise @bytes.Truncated("lsa.body", header.length - 20, bytes.length() - 20)
  }
  if options.strict_length && header.length != bytes.length() {
    raise @bytes.InvalidValue(
      "lsa.length",
      "declared " +
      header.length.to_string() +
      " but got " +
      bytes.length().to_string(),
    )
  }
  // The checksum helper already uses the declared length. Continue from
  // the existing reader so trailing data never enters the body decoder.
  if options.verify_checksum && !@checksum.verify_lsa_checksum(bytes) {
    raise @bytes.ChecksumMismatch("lsa")
  }
  if options.strict_length {
    validate_wire_header(header, embedded=false)
  }
  let body_bytes = reader.bytes("lsa.body", header.length - 20)
  let body = decode_lsa_body(header, body_bytes, options.strict_length)
  if options.strict_length && body is Network(network) {
    check_network_members(network.attached_routers, header.advertising_router)
  }
  { header, body, }
}

///|
fn decode_lsa_body(
  header : LsaHeader,
  body : Bytes,
  strict : Bool,
) -> LsaBody raise @bytes.OspfError {
  match header.ls_type {
    Router => decode_router_body(body, strict)
    Network => decode_network_body(body)
    SummaryIp => decode_summary_body(body, false)
    SummaryAsbr => decode_summary_body(body, true)
    AsExternal => decode_as_external_body(body)
    Other(_) => Unknown(body)
  }
}

///|
fn decode_router_body(
  body : Bytes,
  strict : Bool,
) -> LsaBody raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(body)
  let flags = reader.u8("router.flags")
  let reserved = reader.u8("router.zero")
  if strict && (flags & 0xf8) != 0 {
    raise @bytes.InvalidValue(
      "router.flags", "nonzero reserved bits in RFC 2328 flags",
    )
  }
  if strict && reserved != 0 {
    raise @bytes.InvalidValue("router.zero", "reserved octet must be zero")
  }
  let count = reader.u16("router.num_links")
  let links : Array[RouterLink] = []
  for _ in 0..<count {
    let link_id = reader.u32("router.link_id")
    let link_data = reader.u32("router.link_data")
    let kind_code = reader.u8("router.link_type")
    let num_tos = reader.u8("router.num_tos")
    let metric = reader.u16("router.metric")
    let kind = match RouterLinkKind::from_code(kind_code) {
      Some(value) => value
      None =>
        raise @bytes.InvalidValue(
          "router.link_type",
          "must be 1..4, got " + kind_code.to_string(),
        )
    }
    if strict {
      check_link_cost(kind, metric)
    }
    let tos_blocks : Array[Bytes] = []
    for _ in 0..<num_tos {
      tos_blocks.push(reader.bytes("router.tos_block", 4))
    }
    links.push({ link_id, link_data, kind, metric, tos_blocks, })
  }
  if reader.remaining() != 0 {
    raise @bytes.InvalidValue(
      "router.body",
      "trailing bytes: " + reader.remaining().to_string(),
    )
  }
  Router({
    v_bit: (flags & 0x04) != 0,
    e_bit: (flags & 0x02) != 0,
    b_bit: (flags & 0x01) != 0,
    links,
  })
}

///|
fn decode_network_body(body : Bytes) -> LsaBody raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(body)
  let network_mask = reader.u32("network.network_mask")
  if reader.remaining() % 4 != 0 {
    raise @bytes.InvalidValue("network.attached_routers", "not a multiple of 4")
  }
  let attached_routers : Array[Int64] = []
  while reader.remaining() > 0 {
    attached_routers.push(reader.u32("network.attached_router"))
  }
  Network({ network_mask, attached_routers, })
}

///|
fn decode_summary_body(
  body : Bytes,
  is_asbr : Bool,
) -> LsaBody raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(body)
  let network_mask = reader.u32("summary.network_mask")
  if is_asbr && network_mask != 0 {
    raise @bytes.InvalidValue(
      "summary.network_mask", "must be zero for Type 4 summary-LSAs",
    )
  }
  // A.4.4: one mandatory zero octet, then a 24-bit metric.
  if reader.u8("summary.tos") != 0 {
    raise @bytes.InvalidValue("summary.tos", "the first metric must have TOS 0")
  }
  let metric = reader.u24("summary.metric")
  let tos_blocks : Array[Bytes] = []
  while reader.remaining() > 0 {
    tos_blocks.push(reader.bytes("summary.tos_block", 4))
  }
  Summary({ network_mask, metric, tos_blocks, })
}

///|
fn decode_as_external_body(body : Bytes) -> LsaBody raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(body)
  let network_mask = reader.u32("external.network_mask")
  let flags = reader.u8("external.flags")
  if (flags & 0x7f) != 0 {
    raise @bytes.InvalidValue(
      "external.tos", "the first metric must have TOS 0",
    )
  }
  let metric = reader.u24("external.metric")
  let forwarding_address = reader.u32("external.forwarding_address")
  let external_route_tag = reader.u32("external.tag")
  let tos_blocks : Array[Bytes] = []
  while reader.remaining() > 0 {
    tos_blocks.push(reader.bytes("external.tos_block", 12))
  }
  AsExternal({
    network_mask,
    e_bit: (flags & 0x80) != 0,
    metric,
    forwarding_address,
    external_route_tag,
    tos_blocks,
  })
}

///|
pub fn LsaBody::reencode_for_comparison(self : LsaBody) -> Bytes {
  encode_lsa_body(self)
}

///|
/// Encodes a trusted LSA. Use encode_lsa_checked for caller-built values. `length` and `checksum` in the
/// header are recomputed, so callers may pass placeholders.
pub fn encode_lsa(lsa : Lsa) -> Bytes {
  let writer = @bytes.ByteWriter::new()
  let body = encode_lsa_body(lsa.body)
  writer.u16(lsa.header.ls_age)
  writer.u8(lsa.header.options)
  writer.u8(lsa.header.ls_type.code())
  writer.u32(lsa.header.link_state_id)
  writer.u32(lsa.header.advertising_router)
  writer.u32(lsa.header.sequence)
  writer.u16(0) // checksum placeholder
  writer.u16(20 + body.length())
  writer.bytes(body)
  // The checksum placeholder is already zero. Skip the two age bytes.
  let bytes = writer.to_bytes()
  writer.patch_u16(16, @checksum.fletcher_checksum(bytes[2:].to_owned()))
  writer.to_bytes()
}

///|
/// Re-encodes only the LSA body, so content comparisons can use the same
/// canonical encoding path as wire output.
pub fn encode_lsa_body(body : LsaBody) -> Bytes {
  let writer = @bytes.ByteWriter::new()
  match body {
    Router(router) => {
      let flags = (if router.v_bit { 0x04 } else { 0 }) +
        (if router.e_bit { 0x02 } else { 0 }) +
        (if router.b_bit { 0x01 } else { 0 })
      writer.u8(flags)
      writer.u8(0)
      writer.u16(router.links.length())
      for link in router.links {
        writer.u32(link.link_id)
        writer.u32(link.link_data)
        writer.u8(link.kind.code())
        writer.u8(link.tos_blocks.length())
        writer.u16(link.metric)
        for block in link.tos_blocks {
          writer.bytes(block)
        }
      }
    }
    Network(network) => {
      writer.u32(network.network_mask)
      for router in network.attached_routers {
        writer.u32(router)
      }
    }
    Summary(summary) => {
      writer.u32(summary.network_mask)
      writer.u8(0)
      writer.u24(summary.metric)
      for block in summary.tos_blocks {
        writer.bytes(block)
      }
    }
    AsExternal(external) => {
      writer.u32(external.network_mask)
      writer.u8(if external.e_bit { 0x80 } else { 0 })
      writer.u24(external.metric)
      writer.u32(external.forwarding_address)
      writer.u32(external.external_route_tag)
      for block in external.tos_blocks {
        writer.bytes(block)
      }
    }
    Unknown(raw) => writer.bytes(raw)
  }
  writer.to_bytes()
}
