///|
/// The five OSPF packet types (RFC 2328 A.3.1, table on page 190).
pub(all) enum PacketType {
  Hello // 1
  DatabaseDescription // 2
  LinkStateRequest // 3
  LinkStateUpdate // 4
  LinkStateAck // 5
}

///|
pub fn PacketType::code(self : PacketType) -> Int32 {
  match self {
    Hello => 1
    DatabaseDescription => 2
    LinkStateRequest => 3
    LinkStateUpdate => 4
    LinkStateAck => 5
  }
}

///|
pub fn PacketType::from_code(code : Int32) -> PacketType? {
  match code {
    1 => Some(Hello)
    2 => Some(DatabaseDescription)
    3 => Some(LinkStateRequest)
    4 => Some(LinkStateUpdate)
    5 => Some(LinkStateAck)
    _ => None
  }
}

///|
pub fn PacketType::name(self : PacketType) -> String {
  match self {
    Hello => "hello"
    DatabaseDescription => "database_description"
    LinkStateRequest => "link_state_request"
    LinkStateUpdate => "link_state_update"
    LinkStateAck => "link_state_ack"
  }
}

///|
/// The 24-byte OSPF packet header (RFC 2328 A.3.1). `packet_length` counts the
/// header itself and must equal the PDU length in strict mode.
pub(all) struct PacketHeader {
  version : Int32
  packet_type : PacketType
  packet_length : Int32
  router_id : Int64
  area_id : Int64
  checksum : Int32
  auth_type : Int32
  authentication : Bytes
}

///|
/// One Link State Request entry (RFC 2328 A.3.4): 12 bytes.
pub(all) struct LinkStateRequest {
  ls_type : Int64
  link_state_id : Int64
  advertising_router : Int64
}

///|
/// Hello packet body (RFC 2328 A.3.2).
pub(all) struct HelloPacket {
  network_mask : Int64
  hello_interval : Int32
  options : Int32
  router_priority : Int32
  router_dead_interval : Int64
  designated_router : Int64
  backup_designated_router : Int64
  neighbors : Array[Int64]
}

///|
/// Database Description body (RFC 2328 A.3.3). `flags` keeps the I/M/MS bits.
pub(all) struct DatabaseDescriptionPacket {
  interface_mtu : Int32
  options : Int32
  i_bit : Bool
  m_bit : Bool
  ms_bit : Bool
  dd_sequence : Int64
  lsa_headers : Array[@lsa.LsaHeader]
}

///|
/// Link State Update body (RFC 2328 A.3.5).
pub(all) struct LinkStateUpdatePacket {
  lsa_count : Int64
  lsas : Array[@lsa.Lsa]
}

///|
/// A decoded OSPF PDU.
pub(all) enum Packet {
  Hello(PacketHeader, HelloPacket)
  DatabaseDescription(PacketHeader, DatabaseDescriptionPacket)
  LinkStateRequest(PacketHeader, Array[LinkStateRequest])
  LinkStateUpdate(PacketHeader, LinkStateUpdatePacket)
  LinkStateAck(PacketHeader, Array[@lsa.LsaHeader])
}

///|
pub fn Packet::header(self : Packet) -> PacketHeader {
  match self {
    Hello(header, _) => header
    DatabaseDescription(header, _) => header
    LinkStateRequest(header, _) => header
    LinkStateUpdate(header, _) => header
    LinkStateAck(header, _) => header
  }
}

///|
pub fn Packet::type_name(self : Packet) -> String {
  self.header().packet_type.name()
}
