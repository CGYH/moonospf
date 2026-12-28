///|
test "toolchain baseline matches the recorded floor" {
  let baseline = ToolchainBaseline::current()
  assert_eq(baseline.moonc, "moonc v1.0.0-rc3+59b6157b9 (2026-12-22)")
  assert_eq(MOONC_FLOOR, "1.0.0-rc3")
  assert_eq(baseline.moon, "moon 0.1.20261218 (6ec65ea 2026-12-18)")
  assert_eq(baseline.moonrun, "moonrun 0.1.20261218 (6ec65ea 2026-12-18)")
  assert_eq(baseline.verified_on, "2026-12-28")
  assert_eq(baseline_summary(), baseline.moonc)
}
