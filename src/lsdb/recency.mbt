///|
pub const MAX_AGE_DIFF : Int32 = 900

///|
pub const INITIAL_SEQUENCE : Int64 = 2147483649L

///|
pub const MAX_SEQUENCE : Int64 = 0x7fffffffL

///|
pub(all) enum LsaRecency {
  Newer
  Same
  Older
  DifferentIdentity
}

///|
/// RFC 2328 12.1.6 uses a linear signed 32-bit sequence space, not unsigned
/// comparison or modular arithmetic. 0x80000000 is reserved and is rejected
/// by validate_sequence.
pub fn validate_sequence(sequence : Int64) -> Unit raise @bytes.OspfError {
  if sequence < 0L || sequence > 0xffffffffL {
    raise @bytes.InvalidValue("lsa.sequence", "outside the 32-bit field")
  }
  if sequence == 2147483648L {
    raise @bytes.InvalidValue(
      "lsa.sequence", "0x80000000 is reserved (RFC 2328 12.1.6)",
    )
  }
}

///|
pub fn next_sequence(sequence : Int64) -> Int64? {
  let _ = try {
    validate_sequence(sequence)
    true
  } catch {
    _ => false
  }
  if sequence == MAX_SEQUENCE {
    None
  } else {
    Some((sequence + 1L) & 0xffffffffL)
  }
}

///|
pub fn age_lsa(age : Int32, elapsed : Int32) -> Int32 raise @bytes.OspfError {
  if age < 0 || age > MAX_AGE || elapsed < 0 {
    raise @bytes.InvalidValue(
      "lsa.ls_age", "age and elapsed seconds must be in range",
    )
  }
  if elapsed >= MAX_AGE - age {
    MAX_AGE
  } else {
    age + elapsed
  }
}

///|
/// Ordered comparison from RFC 2328 13.1, including 12.1.7's unsigned checksum
/// tie break and the strict "more than MaxAgeDiff" age boundary.
pub fn compare_recency(
  candidate : @lsa.LsaHeader,
  installed : @lsa.LsaHeader,
) -> LsaRecency {
  if candidate.ls_type.code() != installed.ls_type.code() ||
    candidate.link_state_id != installed.link_state_id ||
    candidate.advertising_router != installed.advertising_router {
    return DifferentIdentity
  }
  if candidate.sequence != installed.sequence {
    return if signed_sequence(candidate.sequence) >
      signed_sequence(installed.sequence) {
      Newer
    } else {
      Older
    }
  }
  if candidate.checksum != installed.checksum {
    return if candidate.checksum > installed.checksum { Newer } else { Older }
  }
  if candidate.ls_age == MAX_AGE && installed.ls_age != MAX_AGE {
    return Newer
  }
  if installed.ls_age == MAX_AGE && candidate.ls_age != MAX_AGE {
    return Older
  }
  if candidate.ls_age < installed.ls_age &&
    installed.ls_age - candidate.ls_age > MAX_AGE_DIFF {
    Newer
  } else if installed.ls_age < candidate.ls_age &&
    candidate.ls_age - installed.ls_age > MAX_AGE_DIFF {
    Older
  } else {
    Same
  }
}

///|
fn signed_sequence(sequence : Int64) -> Int64 {
  if sequence >= 2147483648L {
    sequence - 4294967296L
  } else {
    sequence
  }
}

///|
pub(all) enum InstallAction {
  InstalledNew
  ReplacedNewer
  IgnoredSame
  RejectedOlder
}

///|
/// Deterministic database-only portion of RFC 2328 13.2. Flooding,
/// retransmission-list changes and neighbor acknowledgements are separate and
/// are not claimed by this API.
pub fn Lsdb::install(self : Lsdb, candidate : @lsa.Lsa) -> InstallAction {
  match
    self.lookup(
      candidate.header.ls_type.code(),
      candidate.header.link_state_id,
      candidate.header.advertising_router,
    ) {
    None => {
      let _ = self.insert(candidate)
      InstalledNew
    }
    Some(current) =>
      match compare_recency(candidate.header, current.header) {
        Newer => {
          let _ = self.insert(candidate)
          ReplacedNewer
        }
        Same => IgnoredSame
        Older => RejectedOlder
        DifferentIdentity => InstalledNew
      }
  }
}

///|
/// Content changes relevant to routing, excluding age alone and excluding
/// sequence/checksum changes (RFC 2328 13.2).
pub fn routing_content_changed(before : @lsa.Lsa, after : @lsa.Lsa) -> Bool {
  before.header.options != after.header.options ||
  (before.header.ls_age == MAX_AGE) != (after.header.ls_age == MAX_AGE) ||
  before.header.length != after.header.length ||
  before.body.reencode_for_comparison() != after.body.reencode_for_comparison()
}
