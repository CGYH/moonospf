///|
/// The three AuType values assigned by RFC 2328 appendix D, table 20.
#derive(Eq)
pub(all) enum AuthType {
  NullAuth
  SimplePassword
  Cryptographic
}

///|
pub fn AuthType::code(self : AuthType) -> Int32 {
  match self {
    NullAuth => 0
    SimplePassword => 1
    Cryptographic => 2
  }
}

///|
pub fn AuthType::from_code(code : Int32) -> AuthType raise @bytes.OspfError {
  match code {
    0 => NullAuth
    1 => SimplePassword
    2 => Cryptographic
    _ => raise @bytes.InvalidValue("packet.auth_type", "reserved AuType")
  }
}

///|
pub(all) struct CryptographicFields {
  key_id : Int32
  auth_data_len : Int32
  sequence : Int64
}

///|
pub fn validate_auth_fields(
  auth_type : Int32,
  authentication : Bytes,
) -> Unit raise @bytes.OspfError {
  let _ = AuthType::from_code(auth_type)
  if authentication.length() != 8 {
    raise @bytes.InvalidValue("packet.authentication", "must be 64 bits")
  }
  if auth_type == 2 {
    if authentication.at(0) != b'\x00' || authentication.at(1) != b'\x00' {
      raise @bytes.InvalidValue("packet.auth.reserved", "must be zero")
    }
    if authentication.at(3) == b'\x00' {
      raise @bytes.InvalidValue("packet.auth.data_len", "must not be zero")
    }
  }
}

///|
pub fn cryptographic_fields(
  authentication : Bytes,
) -> CryptographicFields raise @bytes.OspfError {
  validate_auth_fields(2, authentication)
  {
    key_id: authentication.at(2).to_int(),
    auth_data_len: authentication.at(3).to_int(),
    sequence: (
      (authentication.at(4).to_int64() * 256L + authentication.at(5).to_int64()) *
      256L +
      authentication.at(6).to_int64()
    ) *
    256L +
    authentication.at(7).to_int64(),
  }
}

///|
pub(all) enum AuthVerdict {
  Authenticated
  Rejected(String)
  CryptographicUnverified(String)
}

///|
/// Offline checks that do not require clocks, neighbors or a digest provider.
/// Cryptographic field, replay and trailer checks are completed, but a valid
/// result is explicitly unverified: MD5 itself is not claimed here.
pub fn verify_offline_authentication(
  pdu : Bytes,
  expected_type : Int32,
  simple_password : Bytes,
  previous_crypto_sequence : Int64,
) -> AuthVerdict raise @bytes.OspfError {
  if pdu.length() < 24 {
    raise @bytes.Truncated("packet.header", 24, pdu.length())
  }
  let auth_type = @bytes.peek_u16(pdu, 14).unwrap()
  let authentication = match @bytes.from_view(pdu, 16, 24) {
    Some(value) => value
    None => Bytes::make(0, b'\x00')
  }
  validate_auth_fields(auth_type, authentication)
  let packet_length = @bytes.peek_u16(pdu, 2).unwrap()
  if packet_length < 24 || packet_length > pdu.length() {
    raise @bytes.InvalidValue("packet.length", "outside received buffer")
  }
  let body = @bytes.from_view(pdu, 0, packet_length).unwrap()
  if auth_type != expected_type {
    return Rejected("AuType does not match interface configuration")
  }
  match auth_type {
    0 | 1 => {
      if packet_length != pdu.length() {
        return Rejected("unexpected authentication trailer")
      }
      if !@checksum.verify_packet_checksum(body) {
        return Rejected("packet checksum mismatch")
      }
      if auth_type == 0 {
        Authenticated
      } else if simple_password.length() != 8 {
        Rejected("configured simple password is not 64 bits")
      } else if simple_password_matches(pdu, simple_password) {
        Authenticated
      } else {
        Rejected("simple password mismatch")
      }
    }
    2 => {
      if @bytes.peek_u16(pdu, 12).unwrap() != 0 {
        return Rejected("cryptographic checksum field must be zero")
      }
      let fields = cryptographic_fields(authentication)
      if fields.sequence < previous_crypto_sequence {
        Rejected("cryptographic sequence number decreased")
      } else if fields.auth_data_len != pdu.length() - packet_length {
        Rejected("appended digest length does not match Auth Data Len")
      } else {
        CryptographicUnverified(
          "fields, replay window and digest length accepted; MD5 digest is not implemented",
        )
      }
    }
    _ => Rejected("reserved AuType")
  }
}

///|
fn simple_password_matches(pdu : Bytes, password : Bytes) -> Bool {
  if password.length() != 8 {
    return false
  }
  for index in 0..<8 {
    if pdu.at(16 + index) != password.at(index) {
      return false
    }
  }
  true
}
