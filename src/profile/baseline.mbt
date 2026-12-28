///|
/// Verified toolchain used for the current source release.
///
/// These values are static. Use moon version --all to inspect a local installation.
pub(all) struct ToolchainBaseline {
  moon : String
  moonc : String
  moonrun : String
  verified_on : String
}

///|
pub fn ToolchainBaseline::current() -> ToolchainBaseline {
  {
    moon: "moon 0.1.20261218 (6ec65ea 2026-12-18)",
    moonc: "moonc v1.0.0-rc3+59b6157b9 (2026-12-22)",
    moonrun: "moonrun 0.1.20261218 (6ec65ea 2026-12-18)",
    verified_on: "2026-12-28",
  }
}

///|
/// Minimum moonc compiler version, independent of the moon CLI release.
pub const MOONC_FLOOR : String = "1.0.0-rc3"

///|
pub fn baseline_summary() -> String {
  let baseline = ToolchainBaseline::current()
  baseline.moonc
}
