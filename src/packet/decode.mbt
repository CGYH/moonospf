///|
/// Decodes a complete OSPF PDU. The header is validated first (version 2,
/// declared length), then the body is dispatched on the packet type.
pub fn decode_packet(
  bytes : Bytes,
  options : @lsa.DecodeOptions,
) -> Packet raise @bytes.OspfError {
  if bytes.length() < 24 {
    raise @bytes.Truncated("packet.header", 24, bytes.length())
  }
  let reader = @bytes.ByteReader::new(bytes)
  let version = reader.u8("packet.version")
  if version != 2 {
    raise @bytes.InvalidValue(
      "packet.version",
      "must be 2, got " + version.to_string(),
    )
  }
  let type_code = reader.u8("packet.type")
  let packet_type = match PacketType::from_code(type_code) {
    Some(value) => value
    None => raise @bytes.Unsupported("packet.type." + type_code.to_string())
  }
  let packet_length = reader.u16("packet.length")
  if packet_length < 24 {
    raise @bytes.InvalidValue("packet.length", "must be at least 24")
  }
  if options.strict_length && packet_length != bytes.length() {
    raise @bytes.InvalidValue(
      "packet.length",
      "declared " +
      packet_length.to_string() +
      " but got " +
      bytes.length().to_string(),
    )
  }
  if packet_length > bytes.length() {
    raise @bytes.Truncated("packet", packet_length, bytes.length())
  }
  let router_id = reader.u32("packet.router_id")
  let area_id = reader.u32("packet.area_id")
  let checksum = reader.u16("packet.checksum")
  let auth_type = reader.u16("packet.auth_type")
  let authentication = reader.bytes("packet.authentication", 8)
  validate_auth_fields(auth_type, authentication)
  if options.verify_checksum && auth_type == 2 && checksum != 0 {
    raise @bytes.InvalidValue(
      "packet.checksum", "must be zero for cryptographic authentication",
    )
  }
  if options.verify_checksum && auth_type != 2 {
    let pdu = if bytes.length() == packet_length {
      bytes
    } else {
      bytes[:packet_length].to_owned()
    }
    if !@checksum.verify_packet_checksum(pdu) {
      raise @bytes.ChecksumMismatch("packet")
    }
  }
  let header : PacketHeader = {
    version,
    packet_type,
    packet_length,
    router_id,
    area_id,
    checksum,
    auth_type,
    authentication,
  }
  let body_bytes = reader.bytes("packet.body", packet_length - 24)
  match packet_type {
    Hello => Hello(header, decode_hello(body_bytes))
    DatabaseDescription =>
      DatabaseDescription(
        header,
        decode_database_description(body_bytes, options),
      )
    LinkStateRequest =>
      LinkStateRequest(header, decode_link_state_request(body_bytes))
    LinkStateUpdate =>
      LinkStateUpdate(header, decode_link_state_update(body_bytes, options))
    LinkStateAck =>
      LinkStateAck(
        header,
        decode_headers(
          @bytes.ByteReader::new(body_bytes),
          "ack.lsa_headers",
          options,
        ),
      )
  }
}

///|
fn decode_hello(body : Bytes) -> HelloPacket raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(body)
  let network_mask = reader.u32("hello.network_mask")
  let hello_interval = reader.u16("hello.hello_interval")
  let options = reader.u8("hello.options")
  let router_priority = reader.u8("hello.router_priority")
  let router_dead_interval = reader.u32("hello.router_dead_interval")
  let designated_router = reader.u32("hello.designated_router")
  let backup_designated_router = reader.u32("hello.backup_designated_router")
  if reader.remaining() % 4 != 0 {
    raise @bytes.InvalidValue("hello.neighbors", "not a multiple of 4")
  }
  let neighbors : Array[Int64] = []
  while reader.remaining() > 0 {
    neighbors.push(reader.u32("hello.neighbor"))
  }
  {
    network_mask,
    hello_interval,
    options,
    router_priority,
    router_dead_interval,
    designated_router,
    backup_designated_router,
    neighbors,
  }
}

///|
fn decode_database_description(
  body : Bytes,
  options : @lsa.DecodeOptions,
) -> DatabaseDescriptionPacket raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(body)
  let interface_mtu = reader.u16("dd.interface_mtu")
  let packet_options = reader.u8("dd.options")
  let flags = reader.u8("dd.flags")
  if options.strict_length && (flags & 0xf8) != 0 {
    raise @bytes.InvalidValue(
      "dd.flags", "nonzero reserved bits in RFC 2328 flags",
    )
  }
  let dd_sequence = reader.u32("dd.sequence")
  let headers = decode_headers(reader, "dd.lsa_headers", options)
  {
    interface_mtu,
    options: packet_options,
    i_bit: (flags & 0x04) != 0,
    m_bit: (flags & 0x02) != 0,
    ms_bit: (flags & 0x01) != 0,
    dd_sequence,
    lsa_headers: headers,
  }
}

///|
fn decode_link_state_request(
  body : Bytes,
) -> Array[LinkStateRequest] raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(body)
  if reader.remaining() % 12 != 0 {
    raise @bytes.InvalidValue("lsr.entries", "not a multiple of 12")
  }
  let entries : Array[LinkStateRequest] = []
  while reader.remaining() > 0 {
    entries.push({
      ls_type: reader.u32("lsr.ls_type"),
      link_state_id: reader.u32("lsr.link_state_id"),
      advertising_router: reader.u32("lsr.advertising_router"),
    })
  }
  entries
}

///|
fn decode_link_state_update(
  body : Bytes,
  options : @lsa.DecodeOptions,
) -> LinkStateUpdatePacket raise @bytes.OspfError {
  let reader = @bytes.ByteReader::new(body)
  let lsa_count = reader.u32("lsu.lsa_count")
  let lsas : Array[@lsa.Lsa] = []
  while reader.remaining() > 0 {
    if reader.remaining() < 20 {
      raise @bytes.Truncated("lsu.lsa_header", 20, reader.remaining())
    }
    let length = @bytes.peek_u16(reader.data, reader.position() + 18).unwrap()
    if length < 20 || length > reader.remaining() {
      raise @bytes.InvalidValue(
        "lsu.lsa_length",
        "declared " +
        length.to_string() +
        " with " +
        reader.remaining().to_string() +
        " left",
      )
    }
    lsas.push(@lsa.decode_lsa(reader.bytes("lsu.lsa", length), options))
  }
  if lsas.length().to_int64() != lsa_count {
    raise @bytes.InvalidValue(
      "lsu.lsa_count",
      "declared " +
      lsa_count.to_string() +
      " but parsed " +
      lsas.length().to_string(),
    )
  }
  { lsa_count, lsas, }
}

///|
fn decode_headers(
  reader : @bytes.ByteReader,
  field : String,
  options : @lsa.DecodeOptions,
) -> Array[@lsa.LsaHeader] raise @bytes.OspfError {
  if reader.remaining() % 20 != 0 {
    raise @bytes.InvalidValue(field, "not a multiple of 20")
  }
  let headers : Array[@lsa.LsaHeader] = []
  while reader.remaining() > 0 {
    let header = @lsa.decode_lsa_header(reader)
    if options.strict_length {
      @lsa.validate_wire_header(header, embedded=true)
    } else if options.verify_checksum && header.checksum == 0 {
      raise @bytes.InvalidValue(
        "lsa.checksum", "embedded LSA checksum must not be zero",
      )
    }
    headers.push(header)
  }
  headers
}
