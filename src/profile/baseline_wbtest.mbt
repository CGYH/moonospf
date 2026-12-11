///|
test "toolchain baseline matches the recorded floor" {
  let baseline = ToolchainBaseline::current()
  assert_eq(baseline.moonc, "moonc v1.0.0-rc1+3c0520448 (2026-11-26)")
  assert_eq(MOONC_FLOOR, "1.0.0-rc1")
  assert_eq(ToolchainBaseline::current().moon, baseline.moon)
  assert_eq(baseline_summary(), baseline.moonc)
}
