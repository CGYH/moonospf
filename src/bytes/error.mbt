///|
/// Stable error type shared by every fallible public interface.
///
/// `field` is a stable English identifier (never a localized string) so that
/// acceptance fixtures can assert on it without depending on presentation.
pub(all) suberror OspfError {
  Truncated(String, Int32, Int32)
  InvalidValue(String, String)
  ChecksumMismatch(String)
  Unsupported(String)
}

///|
pub fn OspfError::code(self : OspfError) -> String {
  match self {
    Truncated(_, _, _) => "truncated"
    InvalidValue(_, _) => "invalid_value"
    ChecksumMismatch(_) => "checksum_mismatch"
    Unsupported(_) => "unsupported"
  }
}

///|
pub fn OspfError::field_name(self : OspfError) -> String {
  match self {
    Truncated(field, _, _) => field
    InvalidValue(field, _) => field
    ChecksumMismatch(kind) => kind
    Unsupported(kind) => kind
  }
}

///|
pub fn OspfError::message(self : OspfError) -> String {
  match self {
    Truncated(field, need, have) =>
      "truncated " +
      field +
      ": need " +
      need.to_string() +
      " bytes, have " +
      have.to_string()
    InvalidValue(field, detail) => "invalid " + field + ": " + detail
    ChecksumMismatch(kind) => "checksum mismatch: " + kind
    Unsupported(kind) => "unsupported: " + kind
  }
}
