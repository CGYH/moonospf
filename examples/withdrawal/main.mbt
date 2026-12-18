///|
/// Read a two-area snapshot and remove the only Type 4 route to its ASBR.
/// Run from the module root with: moon run examples/withdrawal --target native
fn main {
  let text = @fs.read_text("fixtures/multarea/external-forwarding.json") catch {
    _ => abort("run from the module root with the example fixture available")
  }
  let (areas, root, compatible) = match
    @spf_fixture.parse_multarea_fixture(text) {
    Ok(value) => value
    Err(reason) => abort(reason)
  }
  demonstrate(areas, root, compatible) catch {
    error => abort(error.message())
  }
}

///|
fn demonstrate(
  areas : Array[@spf.AreaInput],
  root : Int64,
  compatible : Bool,
) -> Unit raise @bytes.OspfError {
  let table = @spf.RouteTable::compute(areas, root, compatible, fn(_, _) { 0L })
  let mask = 0xffffff00L
  let e1 = @bytes.parse_dotted_quad("198.51.100.0").unwrap()
  let e2 = @bytes.parse_dotted_quad("203.0.113.0").unwrap()
  let first = table.lookup(RouteNetwork, e1, mask).unwrap()
  let second = table.lookup(RouteNetwork, e2, mask).unwrap()
  println(
    "Before: E1 cost=\{first.cost}, E2 cost=\{second.cost} type2_cost=\{second.type2_cost}",
  )

  // MaxAge wins a tie on sequence and checksum. Update the shared input
  // first, then invalidate the paths that depend on this ASBR.
  let backbone = for area in areas {
    if area.area_id == 0 {
      break area
    }
  } nobreak {
    abort("backbone area missing")
  }
  let summary = match backbone.db.by_type(4) {
    [lsa] => lsa
    _ => abort("expected one Type 4 summary")
  }
  let withdrawal = { ..summary, header: { ..summary.header, ls_age: 3600, }, }
  match backbone.db.install(withdrawal) {
    ReplacedNewer => table.incremental_summary(withdrawal, backbone.area_id)
    _ => abort("expected a newer Type 4 instance")
  }

  if table.lookup(RouteNetwork, e1, mask) is Some(_) ||
    table.lookup(RouteNetwork, e2, mask) is Some(_) {
    abort("an external route survived the ASBR withdrawal")
  }
  let prefix = @bytes.parse_dotted_quad("172.16.2.0").unwrap()
  let internal = table.lookup(RouteNetwork, prefix, mask).unwrap()
  println("After: E1 and E2 withdrawn, 172.16.2.0/24 cost=\{internal.cost}")

  let fresh = @spf.RouteTable::compute(areas, root, compatible, fn(_, _) { 0L })
  if @report.multarea_json(table) != @report.multarea_json(fresh) {
    abort("incremental result differs from full recomputation")
  }
  println("Verified: \{table.routes.length()} routes match full recomputation")
}
