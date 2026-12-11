///|
test "packet JSON is deterministic and complete for a captured hello" {
  let hex = "0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000"
  let bytes = @bytes.from_hex(hex).unwrap()
  let packet = @packet.decode_packet(bytes, @lsa.DecodeOptions::strict()) catch {
    _ => abort("fixture must decode")
  }
  let first = packet_json(packet)
  let second = packet_json(packet)
  assert_eq(first, second)
  assert_true(first.contains("\"type\":\"hello\""))
  assert_true(first.contains("\"router_id\":\"192.168.170.8\""))
  assert_true(first.contains("\"network_mask\":\"255.255.255.0\""))
  assert_true(first.contains("\"hello_interval\":10"))
}

///|
test "error envelope carries a stable code and field" {
  let bytes = @bytes.from_hex(
    "0201002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000",
  ).unwrap()
  let bad = @bytes.from_hex(
    "0301002cc0a8aa0800000001273b00000000000000000000ffffff00000a020100000028c0a8aa0800000000",
  ).unwrap()
  let _ = bytes
  let result = Ok(@packet.decode_packet(bad, @lsa.DecodeOptions::strict())) catch {
    error => Err(error)
  }
  let json = decode_result_json(result)
  assert_true(json.contains("\"ok\":false"))
  assert_true(json.contains("\"code\":\"invalid_value\""))
  assert_true(json.contains("\"field\":\"packet.version\""))
}
