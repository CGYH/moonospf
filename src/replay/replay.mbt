///|
/// Installation counters describe the supplied sequence, not elapsed time.
/// MaxAge instances are retained by the database but excluded from SPF.
pub(all) struct ReplayResult {
  packet_count : Int32
  update_count : Int32
  installed : Int32
  replaced : Int32
  duplicates : Int32
  older : Int32
  table : @spf.RouteTable
}

///|
/// Decode an ordered, offline capture of OSPF PDUs. Only Null authentication
/// is supported here: checksum verification is not a password or digest check.
/// Type 5 identities are AS-wide. Other supported LSAs are scoped by area.
/// The supplied root must have a usable Router-LSA in each observed LSU area.
pub fn replay(
  packets : Array[Bytes],
  root : Int64,
  compatible : Bool,
  interface_of : (Int64, Int64) -> Int64,
) -> ReplayResult raise @bytes.OspfError {
  let areas : Array[@spf.AreaInput] = []
  let external = @lsdb.Lsdb::new()
  let mut updates = 0
  let mut installed = 0
  let mut replaced = 0
  let mut duplicates = 0
  let mut older = 0
  for i in 0..<packets.length() {
    let prefix = "packets[" + i.to_string() + "]"
    let packet = @packet.decode_packet(packets[i], @lsa.DecodeOptions::strict()) catch {
      error =>
        raise @bytes.InvalidValue(
          prefix + "." + error.field_name(),
          error.message(),
        )
    }
    if packet.header().auth_type != 0 {
      raise @bytes.Unsupported(prefix + ".auth_type")
    }
    let update = match packet {
      @packet.Packet::LinkStateUpdate(_, body) => body
      _ => continue
    }
    updates = updates + 1
    let area = find_area(areas, packet.header().area_id)
    for lsa in update.lsas {
      let db = match lsa.header.ls_type {
        AsExternal => external
        Other(_) => raise @bytes.Unsupported(prefix + ".lsa.ls_type")
        // Strict LSA decoding has already validated the Router-LSA identity.
        _ => area.db
      }
      match db.install(lsa) {
        InstalledNew => installed = installed + 1
        ReplacedNewer => replaced = replaced + 1
        IgnoredSame => duplicates = duplicates + 1
        RejectedOlder => older = older + 1
      }
    }
  }
  if updates == 0 {
    raise @bytes.InvalidValue("packets", "no Link State Updates")
  }
  // Each attached area sees the same AS-wide set. RouteTable de-duplicates
  // identical copies before examining external paths.
  let shared = external.sorted_entries()
  let inputs = areas.map(fn(area) { { ..area, externals: shared, } })
  let table = @spf.RouteTable::compute(inputs, root, compatible, interface_of)
  {
    packet_count: packets.length(),
    update_count: updates,
    installed,
    replaced,
    duplicates,
    older,
    table,
  }
}

///|
fn find_area(areas : Array[@spf.AreaInput], id : Int64) -> @spf.AreaInput {
  for area in areas {
    if area.area_id == id {
      return area
    }
  }
  let area : @spf.AreaInput = {
    area_id: id,
    db: @lsdb.Lsdb::new(),
    externals: [],
    ranges: [],
  }
  areas.push(area)
  area
}

///|
/// Accept a JSON array of hex strings or the packet fixture representation
/// with an input.value string. The expected results never enter computation.
pub fn parse_capture(text : String) -> Array[Bytes] raise @bytes.OspfError {
  let data = @json.parse(text, reject_duplicate_keys=true) catch {
    error =>
      raise @bytes.InvalidValue("packets", "invalid JSON: " + error.to_string())
  }
  let items = match data {
    Array(items) => items
    _ => raise @bytes.InvalidValue("packets", "expected an array")
  }
  let packets : Array[Bytes] = []
  for i in 0..<items.length() {
    let field = "packets[" + i.to_string() + "]"
    let hex = match items[i] {
      String(value) => Some(value)
      Object(fields) =>
        match fields.get("input") {
          Some(Object(input)) => {
            match input.get("encoding") {
              None | Some(String("hex")) => ()
              _ =>
                raise @bytes.InvalidValue(
                  field + ".input.encoding",
                  "expected hex",
                )
            }
            match input.get("value") {
              Some(String(value)) => Some(value)
              _ => None
            }
          }
          _ => None
        }
      _ => None
    }
    match hex {
      None =>
        raise @bytes.InvalidValue(field, "expected a hex string or input.value")
      Some(value) =>
        match @bytes.from_hex(value) {
          None => raise @bytes.InvalidValue(field, "invalid hex")
          Some(bytes) => packets.push(bytes)
        }
    }
  }
  packets
}
