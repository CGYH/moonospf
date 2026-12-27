///|
/// RFC 2328 A.2 assigns DC/EA/N(P)/MC/E in bits 5..1. Bits 7, 6 and 0
/// are unassigned. Received unknown capabilities are ignored, but origination
/// clears them; lossless decoding still preserves them for round trips.
pub const OPTIONS_ASSIGNED_MASK : Int32 = 0x3e

///|
pub(all) struct Options {
  dc : Bool
  ea : Bool
  np : Bool
  mc : Bool
  e : Bool
  unassigned : Int32
}

///|
pub fn Options::decode(raw : Int32) -> Options raise @bytes.OspfError {
  if raw < 0 || raw > 255 {
    raise @bytes.InvalidValue("options", "must fit in one octet")
  }
  {
    dc: (raw & 0x20) != 0,
    ea: (raw & 0x10) != 0,
    np: (raw & 0x08) != 0,
    mc: (raw & 0x04) != 0,
    e: (raw & 0x02) != 0,
    unassigned: raw & (0xff ^ OPTIONS_ASSIGNED_MASK),
  }
}

///|
/// Manually constructed Options must keep unknown bits in their own
/// positions, even if the caller supplied the entire received byte.
pub fn Options::encode(self : Options) -> Int32 {
  (if self.dc { 0x20 } else { 0 }) +
  (if self.ea { 0x10 } else { 0 }) +
  (if self.np { 0x08 } else { 0 }) +
  (if self.mc { 0x04 } else { 0 }) +
  (if self.e { 0x02 } else { 0 }) +
  (self.unassigned & (0xff ^ OPTIONS_ASSIGNED_MASK))
}

///|
pub fn Options::for_origination(self : Options) -> Options {
  { ..self, unassigned: 0, }
}

///|
pub fn Options::diagnostics(self : Options) -> Array[String] {
  let result : Array[String] = []
  if self.unassigned != 0 {
    result.push(
      "unassigned bits ignored on reception and cleared on origination",
    )
  }
  result
}

///|
/// Section 12.1.2 makes E informational for routing, but inconsistent with
/// AS-external or stub-area origination. A.2 itself defines no invalid
/// combination among assigned bits, so this function does not invent one.
pub fn validate_hello_options(
  local_options : Options,
  peer : Options,
) -> Array[String] {
  let result : Array[String] = []
  if local_options.e != peer.e {
    result.push("Hello rejected: E-bit mismatch (9.5)")
  }
  result
}

///|
pub fn validate_lsa_options(lsa : Lsa, stub_area : Bool) -> Array[String] {
  let options = Options::decode(lsa.header.options) catch {
    _ => return ["options does not fit in one octet"]
  }
  let result = options.diagnostics()
  // RFC 2328 12.1.2 treats E as informational. Unknown LSA extensions
  // have no area scope defined by this specification.
  match lsa.header.ls_type {
    Other(_) => ()
    AsExternal =>
      if !options.e {
        result.push("AS-external-LSA should advertise E-bit (12.1.2)")
      }
    _ =>
      if stub_area && options.e {
        result.push(
          "area-scoped LSA in a stub area should clear E-bit (12.1.2)",
        )
      } else if !stub_area && !options.e {
        result.push(
          "area-scoped LSA in a non-stub area should set E-bit (12.1.2)",
        )
      }
  }
  result
}
