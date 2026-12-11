///|
/// LSA type codes as defined by RFC 2328 12.1.3 and A.4.1.
#derive(Eq)
pub(all) enum LsaType {
  Router // 1
  Network // 2
  SummaryIp // 3
  SummaryAsbr // 4
  AsExternal // 5
  Other(Int32) // preserved for forward compatibility, not interpreted
}

///|
pub fn LsaType::code(self : LsaType) -> Int32 {
  match self {
    Router => 1
    Network => 2
    SummaryIp => 3
    SummaryAsbr => 4
    AsExternal => 5
    Other(value) => value
  }
}

///|
pub fn LsaType::from_code(code : Int32) -> LsaType {
  match code {
    1 => Router
    2 => Network
    3 => SummaryIp
    4 => SummaryAsbr
    5 => AsExternal
    _ => Other(code)
  }
}

///|
pub fn LsaType::name(self : LsaType) -> String {
  match self {
    Router => "router"
    Network => "network"
    SummaryIp => "summary_ip"
    SummaryAsbr => "summary_asbr"
    AsExternal => "as_external"
    Other(code) => "other_" + code.to_string()
  }
}

///|
/// The 20-byte LSA header (RFC 2328 A.4.1). `length` counts the header itself.
pub(all) struct LsaHeader {
  ls_age : Int32
  options : Int32
  ls_type : LsaType
  link_state_id : Int64
  advertising_router : Int64
  sequence : Int64
  checksum : Int32
  length : Int32
}

///|
pub fn LsaHeader::key(self : LsaHeader) -> String {
  self.ls_type.name() +
  "|" +
  dotted_quad_id(self.link_state_id) +
  "|" +
  dotted_quad_id(self.advertising_router)
}

///|
/// Identifiers are printed as dotted quads; this helper keeps the dependency on
/// src/bytes explicit without importing it into the data model.
fn dotted_quad_id(value : Int64) -> String {
  let a = (value >> 24) & 0xFFL
  let b = (value >> 16) & 0xFFL
  let c = (value >> 8) & 0xFFL
  let d = value & 0xFFL
  a.to_string() +
  "." +
  b.to_string() +
  "." +
  c.to_string() +
  "." +
  d.to_string()
}

///|
/// Router-LSA link types (RFC 2328 A.4.2): 1 point-to-point, 2 transit,
/// 3 stub, 4 virtual.
#derive(Eq)
pub(all) enum RouterLinkKind {
  PointToPoint
  TransitNetwork
  StubNetwork
  VirtualLink
}

///|
pub fn RouterLinkKind::code(self : RouterLinkKind) -> Int32 {
  match self {
    PointToPoint => 1
    TransitNetwork => 2
    StubNetwork => 3
    VirtualLink => 4
  }
}

///|
pub fn RouterLinkKind::from_code(code : Int32) -> RouterLinkKind? {
  match code {
    1 => Some(PointToPoint)
    2 => Some(TransitNetwork)
    3 => Some(StubNetwork)
    4 => Some(VirtualLink)
    _ => None
  }
}

///|
/// One router-LSA link (12 bytes plus optional TOS blocks).
pub(all) struct RouterLink {
  link_id : Int64
  link_data : Int64
  kind : RouterLinkKind
  metric : Int32
  /// Raw TOS blocks (4 bytes each) preserved for round-trip fidelity; P0 does
  /// not interpret non-zero TOS.
  tos_blocks : Array[Bytes]
}

///|
/// Router-LSA body (RFC 2328 A.4.2).
pub(all) struct RouterLsa {
  v_bit : Bool
  e_bit : Bool
  b_bit : Bool
  links : Array[RouterLink]
}

///|
/// Network-LSA body (RFC 2328 A.4.3).
pub(all) struct NetworkLsa {
  network_mask : Int64
  attached_routers : Array[Int64]
}

///|
/// Summary-LSA body for Type 3 and Type 4 (RFC 2328 A.4.4). `tos_blocks`
/// carries additional TOS metrics verbatim (8 bytes each in the wire format).
pub(all) struct SummaryLsa {
  network_mask : Int64
  metric : Int32
  tos_blocks : Array[Bytes]
}

///|
/// AS-external-LSA body (RFC 2328 A.4.5). `tos_blocks` carries additional TOS
/// metrics verbatim (12 bytes each).
pub(all) struct AsExternalLsa {
  network_mask : Int64
  e_bit : Bool
  metric : Int32
  forwarding_address : Int64
  external_route_tag : Int64
  tos_blocks : Array[Bytes]
}

///|
/// Decoded LSA: common header plus a typed body. Unknown types keep their raw
/// bytes so that Opaque LSAs (RFC 2370) survive a round trip without being
/// claimed as supported.
pub(all) enum LsaBody {
  Router(RouterLsa)
  Network(NetworkLsa)
  Summary(SummaryLsa)
  AsExternal(AsExternalLsa)
  Unknown(Bytes)
}

///|
pub(all) struct Lsa {
  header : LsaHeader
  body : LsaBody
}

///|
pub fn LsaHeader::options(self : LsaHeader) -> Options raise @bytes.OspfError {
  Options::decode(self.options)
}

///|
pub fn router_link_kind_name(kind : RouterLinkKind) -> String {
  match kind {
    PointToPoint => "point_to_point"
    TransitNetwork => "transit_network"
    StubNetwork => "stub_network"
    VirtualLink => "virtual_link"
  }
}
