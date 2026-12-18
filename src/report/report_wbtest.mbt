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

///|
test "multi-area JSON preserves deterministic ECMP path tuples" {
  let table : @spf.RouteTable = {
    root: 0x01010101L,
    areas: [],
    rfc1583_compatible: true,
    routes: [
      {
        destination_kind: @spf.RouteKind::RouteNetwork,
        destination_id: 0xac100000L,
        mask: 0xffffff00L,
        path_type: @spf.PathType::InterArea,
        cost: 15,
        type2_cost: 0,
        area_id: 0,
        advertising_router: 0x02020202L,
        equal_paths: [
          {
            next_hop: { interface: 0x0a000001L, next_router: 0, },
            advertising_router: 0x02020202L,
            area_id: 0,
          },
          {
            next_hop: { interface: 0x0a000101L, next_router: 0, },
            advertising_router: 0x03030303L,
            area_id: 0,
          },
        ],
        lsa_origin: "",
      },
    ],
    internal: [],
    transit_areas: [],
    interface_of: fn(_, _) { 0L },
    dijkstra_runs: 1,
    summary_examined: 2,
    external_examined: 0,
    incremental_action: "",
  }
  let first = multarea_json(table)
  let second = multarea_json(table)
  assert_eq(first, second)
  assert_true(first.contains("\"destination\":\"172.16.0.0\""))
  assert_true(first.contains("\"cost\":15"))
  let two = "\"advertising_router\":\"2.2.2.2\",\"area_id\":\"0.0.0.0\""
  let three = "\"advertising_router\":\"3.3.3.3\",\"area_id\":\"0.0.0.0\""
  assert_true(first.contains(two))
  assert_true(first.contains(three))
  assert_true(first.find(two).unwrap() < first.find(three).unwrap())
}

///|
test "simple password stays in the codec but not the report" {
  let bytes = @bytes.from_hex(
    "0201002c0101010100000000000000016162636465666768ffffff00000a0201000000280000000000000000",
  ).unwrap()
  let packet = @packet.decode_packet(bytes, @lsa.DecodeOptions::lenient())
  let wire = @packet.encode_packet(packet)
  let parsed = @packet.decode_packet(wire, @lsa.DecodeOptions::strict())
  assert_eq(@bytes.to_hex(parsed.header().authentication), "6162636465666768")
  assert_true(packet_json(parsed).contains("[redacted]"))
  assert_false(packet_json(parsed).contains("6162636465666768"))
}
