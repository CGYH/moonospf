///|
/// Toolchain baseline evidence for the P0 profile.
///
/// The values are recorded as plain strings so that the acceptance report can
/// render them without any wall-clock or machine-local data.
pub(all) struct ToolchainBaseline {
  moon : String
  moonc : String
  moonrun : String
  verified_on : String
}

///|
pub fn ToolchainBaseline::current() -> ToolchainBaseline {
  {
    moon: "moon 0.1.20261126 (ccd306a 2026-11-26)",
    moonc: "moonc v1.0.0-rc1+3c0520448 (2026-11-26)",
    moonrun: "moonrun 0.1.20261126 (ccd306a 2026-11-26)",
    verified_on: "2026-12-09",
  }
}

///|
/// The competition floor is moonc >= 1.0.0-rc1; this project records it as a
/// separate constant so it is never confused with the verified release.
pub const MOONC_FLOOR : String = "1.0.0-rc1"

///|
pub fn baseline_summary() -> String {
  let baseline = ToolchainBaseline::current()
  baseline.moonc
}
