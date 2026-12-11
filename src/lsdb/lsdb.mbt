///|
/// A single-area link state database.
///
/// The database is keyed by the LSA identity from RFC 2328 12.1: LS type, Link
/// State ID and Advertising Router. Insertion keeps the most recently received
/// instance for a key (the caller decides which instance is newer); iteration
/// is sorted so that reports and SPF output are deterministic.
pub(all) struct Lsdb {
  entries : Array[@lsa.Lsa]
}

///|
pub fn Lsdb::new() -> Lsdb {
  { entries: [], }
}

///|
/// Key used for identity and ordering: type code, then link state ID, then
/// advertising router.
fn lsa_sort_key(lsa : @lsa.Lsa) -> String {
  lsa.header.key()
}

///|
/// Inserts or replaces an LSA. Returns `true` when a previous instance with the
/// same identity existed.
pub fn Lsdb::insert(self : Lsdb, lsa : @lsa.Lsa) -> Bool {
  let key = lsa_sort_key(lsa)
  for index in 0..<self.entries.length() {
    if lsa_sort_key(self.entries[index]) == key {
      self.entries.set(index, lsa)
      return true
    }
  }
  self.entries.push(lsa)
  false
}

///|
pub fn Lsdb::length(self : Lsdb) -> Int32 {
  self.entries.length()
}

///|
/// Looks up an LSA by identity. MaxAge instances are still returned here; use
/// `lookup_usable` for SPF input, which treats them as absent (RFC 2328 16).
pub fn Lsdb::lookup(
  self : Lsdb,
  ls_type : Int32,
  link_state_id : Int64,
  advertising_router : Int64,
) -> @lsa.Lsa? {
  for lsa in self.entries {
    if lsa.header.ls_type.code() == ls_type &&
      lsa.header.link_state_id == link_state_id &&
      lsa.header.advertising_router == advertising_router {
      return Some(lsa)
    }
  }
  None
}

///|
/// Maximum age per RFC 2328 appendix B: MaxAge is one hour.
pub const MAX_AGE : Int32 = 3600

///|
/// True when the LSA may be used in the routing table calculation. RFC 2328
/// section 16: an LSA whose LS age equals MaxAge is treated as if the lookup
/// had failed.
pub fn lsa_usable(lsa : @lsa.Lsa) -> Bool {
  lsa.header.ls_age < MAX_AGE
}

///|
/// Like `lookup`, but MaxAge instances are reported as absent.
pub fn Lsdb::lookup_usable(
  self : Lsdb,
  ls_type : Int32,
  link_state_id : Int64,
  advertising_router : Int64,
) -> @lsa.Lsa? {
  match self.lookup(ls_type, link_state_id, advertising_router) {
    None => None
    Some(lsa) => if lsa_usable(lsa) { Some(lsa) } else { None }
  }
}

///|
/// Sorted snapshot of all entries, ordered by identity string. The sort is
/// stable across insertion orders, which is what the determinism checks rely on.
pub fn Lsdb::sorted_entries(self : Lsdb) -> Array[@lsa.Lsa] {
  let copy : Array[@lsa.Lsa] = []
  for entry in self.entries {
    copy.push(entry)
  }
  // Insertion sort keeps the dependency surface at zero and is deterministic;
  // P0 databases are small (single area, fixture scale).
  for i in 1..<copy.length() {
    let mut j = i
    while j > 0 && lsa_sort_key(copy[j - 1]) > lsa_sort_key(copy[j]) {
      let tmp = copy[j - 1]
      copy.set(j - 1, copy[j])
      copy.set(j, tmp)
      j = j - 1
    }
  }
  copy
}

///|
/// All LSAs of a given type, in sorted order.
pub fn Lsdb::by_type(self : Lsdb, ls_type : Int32) -> Array[@lsa.Lsa] {
  let result : Array[@lsa.Lsa] = []
  for entry in self.sorted_entries() {
    if entry.header.ls_type.code() == ls_type {
      result.push(entry)
    }
  }
  result
}
