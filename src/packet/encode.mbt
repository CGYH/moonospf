///|
/// Encodes a complete OSPF PDU. The packet length and checksum are recomputed,
/// as is the LSU advertisement count. Callers may leave these fields as zero.
///
/// Authentication type 2 (cryptographic) is left with a zero checksum because
/// RFC 2328 appendix D sets it to zero for AuType 2. The packet stops at
/// Packet Length. Authentication trailers are handled separately.
pub fn encode_packet(packet : Packet) -> Bytes raise @bytes.OspfError {
  let header = packet.header()
  validate_auth_fields(header.auth_type, header.authentication)
  let code = match packet {
    Hello(_, _) => 1
    DatabaseDescription(_, _) => 2
    LinkStateRequest(_, _) => 3
    LinkStateUpdate(_, _) => 4
    LinkStateAck(_, _) => 5
  }
  if header.version != 2 {
    raise @bytes.InvalidValue("packet.version", "expected OSPFv2")
  }
  if header.packet_type.code() != code {
    raise @bytes.InvalidValue("packet.type", "header and body disagree")
  }
  @bytes.check_u32("packet.router_id", header.router_id)
  @bytes.check_u32("packet.area_id", header.area_id)
  let writer = @bytes.ByteWriter::new()
  writer.u8(2)
  writer.u8(header.packet_type.code())
  writer.u16(0) // length placeholder
  writer.u32(header.router_id)
  writer.u32(header.area_id)
  writer.u16(0) // checksum placeholder
  writer.u16(header.auth_type)
  writer.bytes(header.authentication)
  match packet {
    Hello(_, hello) => {
      @bytes.check_u32("hello.network_mask", hello.network_mask)
      @bytes.check_uint("hello.hello_interval", hello.hello_interval, 65535)
      @bytes.check_uint("hello.options", hello.options, 255)
      @bytes.check_uint("hello.router_priority", hello.router_priority, 255)
      @bytes.check_u32("hello.router_dead_interval", hello.router_dead_interval)
      @bytes.check_u32("hello.designated_router", hello.designated_router)
      @bytes.check_u32(
        "hello.backup_designated_router",
        hello.backup_designated_router,
      )
      writer.u32(hello.network_mask)
      writer.u16(hello.hello_interval)
      writer.u8(hello.options)
      writer.u8(hello.router_priority)
      writer.u32(hello.router_dead_interval)
      writer.u32(hello.designated_router)
      writer.u32(hello.backup_designated_router)
      @bytes.check_uint(
        "packet.length",
        hello.neighbors.length(),
        (65535 - 44) / 4,
      )
      for neighbor in hello.neighbors {
        @bytes.check_u32("hello.neighbor", neighbor)
        writer.u32(neighbor)
      }
    }
    DatabaseDescription(_, dd) => {
      @bytes.check_uint("dd.interface_mtu", dd.interface_mtu, 65535)
      @bytes.check_uint("dd.options", dd.options, 255)
      @bytes.check_u32("dd.sequence", dd.dd_sequence)
      writer.u16(dd.interface_mtu)
      writer.u8(dd.options)
      let flags = (if dd.i_bit { 0x04 } else { 0 }) +
        (if dd.m_bit { 0x02 } else { 0 }) +
        (if dd.ms_bit { 0x01 } else { 0 })
      writer.u8(flags)
      writer.u32(dd.dd_sequence)
      @bytes.check_uint(
        "packet.length",
        dd.lsa_headers.length(),
        (65535 - 32) / 20,
      )
      for lsa_header in dd.lsa_headers {
        write_lsa_header(writer, lsa_header)
      }
    }
    LinkStateRequest(_, requests) => {
      @bytes.check_uint("packet.length", requests.length(), (65535 - 24) / 12)
      for request in requests {
        @bytes.check_u32("lsr.ls_type", request.ls_type)
        @bytes.check_u32("lsr.link_state_id", request.link_state_id)
        @bytes.check_u32("lsr.advertising_router", request.advertising_router)
        writer.u32(request.ls_type)
        writer.u32(request.link_state_id)
        writer.u32(request.advertising_router)
      }
    }
    LinkStateUpdate(_, update) => {
      writer.u32(update.lsas.length().to_int64())
      for lsa in update.lsas {
        let wire = @lsa.encode_lsa_checked(lsa)
        if wire.length() > 65535 - writer.length() {
          raise @bytes.InvalidValue("packet.length", "PDU exceeds 65535 bytes")
        }
        writer.bytes(wire)
      }
    }
    LinkStateAck(_, headers) => {
      @bytes.check_uint("packet.length", headers.length(), (65535 - 24) / 20)
      for lsa_header in headers {
        write_lsa_header(writer, lsa_header)
      }
    }
  }
  writer.patch_u16(2, writer.length())
  if header.auth_type != 2 {
    writer.patch_u16(12, @checksum.compute_packet_checksum(writer.to_bytes()))
  }
  writer.to_bytes()
}

///|
fn write_lsa_header(
  writer : @bytes.ByteWriter,
  header : @lsa.LsaHeader,
) -> Unit raise @bytes.OspfError {
  @lsa.validate_wire_header(header, embedded=true)
  writer.u16(header.ls_age)
  writer.u8(header.options)
  writer.u8(header.ls_type.code())
  writer.u32(header.link_state_id)
  writer.u32(header.advertising_router)
  writer.u32(header.sequence)
  writer.u16(header.checksum)
  writer.u16(header.length)
}
