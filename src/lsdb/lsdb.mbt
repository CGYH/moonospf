///|
/// A single-area link state database.
///
/// The database is keyed by the LSA identity from RFC 2328 12.1: LS type, Link
/// State ID and Advertising Router. Use insert for unconditional replacement
/// and install for recency-aware updates of validated LSAs. sorted_entries
/// returns a deterministic snapshot without changing insertion order.
pub(all) struct Lsdb {
  entries : Array[@lsa.Lsa]
}

///|
pub fn Lsdb::new() -> Lsdb {
  { entries: [], }
}

///|
/// Use the numeric tuple for all lookups and updates. A formatted identity
/// is for stable output only, never for protocol comparisons.
fn Lsdb::index_of(
  self : Lsdb,
  ls_type : Int32,
  link_state_id : Int64,
  advertising_router : Int64,
) -> Int32? {
  for index, lsa in self.entries {
    if lsa.header.ls_type.code() == ls_type &&
      lsa.header.link_state_id == link_state_id &&
      lsa.header.advertising_router == advertising_router {
      return Some(index)
    }
  }
  None
}

///|
/// Inserts or replaces an LSA. Returns `true` when a previous instance with the
/// same identity existed.
pub fn Lsdb::insert(self : Lsdb, lsa : @lsa.Lsa) -> Bool {
  let h = lsa.header
  match self.index_of(h.ls_type.code(), h.link_state_id, h.advertising_router) {
    Some(i) => {
      self.entries[i] = lsa
      true
    }
    None => {
      self.entries.push(lsa)
      false
    }
  }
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
  match self.index_of(ls_type, link_state_id, advertising_router) {
    Some(i) => Some(self.entries[i])
    None => None
  }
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
  let copy = self.entries.copy()
  copy.sort_by_key(fn(lsa) { lsa.header.key() })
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
