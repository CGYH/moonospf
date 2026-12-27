///|
test "DD, requests and acknowledgments retain identifiers and unsigned sequence numbers" {
  let header : @packet.PacketHeader = {
    version: 2,
    packet_type: DatabaseDescription,
    packet_length: 52,
    router_id: 0xc0000201L,
    area_id: 0,
    checksum: 10,
    auth_type: 0,
    authentication: b"\x00\x00\x00\x00\x00\x00\x00\x00",
  }
  let lsa : @lsa.LsaHeader = {
    ls_age: 12,
    options: 2,
    ls_type: SummaryIp,
    link_state_id: 0xc6336400L,
    advertising_router: 0xc0000202L,
    sequence: 0x80000001L,
    checksum: 0x21,
    length: 28,
  }
  let dd = packet_json(
    DatabaseDescription(header, {
      interface_mtu: 1500,
      options: 2,
      i_bit: false,
      m_bit: true,
      ms_bit: false,
      dd_sequence: 0xffffffffL,
      lsa_headers: [lsa],
    }),
  )
  assert_true(dd.contains("\"i_bit\":false,\"m_bit\":true,\"ms_bit\":false"))
  assert_true(dd.contains("\"dd_sequence\":\"4294967295\""))
  let ack = packet_json(
    LinkStateAck({ ..header, packet_type: LinkStateAck, packet_length: 44, }, [
      lsa,
    ]),
  )
  for text in [dd, ack] {
    assert_true(text.contains("\"lsa_headers\":[{\"ls_type\":\"summary_ip\""))
    assert_true(
      text.contains(
        "\"sequence\":\"2147483649\",\"checksum\":\"0x0021\",\"length\":28",
      ),
    )
  }
  let request = packet_json(
    LinkStateRequest(
      { ..header, packet_type: LinkStateRequest, packet_length: 36, },
      [
        {
          ls_type: 3,
          link_state_id: lsa.link_state_id,
          advertising_router: lsa.advertising_router,
        },
      ],
    ),
  )
  assert_true(
    request.contains(
      "\"requests\":[{\"ls_type\":3,\"link_state_id\":\"198.51.100.0\",\"advertising_router\":\"192.0.2.2\"}]",
    ),
  )
}

///|
test "LSU projection distinguishes summaries, unsigned external tags and opaque bytes" {
  let header : @lsa.LsaHeader = {
    ls_age: 5,
    options: 2,
    ls_type: SummaryIp,
    link_state_id: 0xcb007100L,
    advertising_router: 0xc0000202L,
    sequence: 0x80000003L,
    checksum: 1,
    length: 28,
  }
  let lsas : Array[@lsa.Lsa] = [
    {
      header,
      body: Summary({ network_mask: 0xffffff00L, metric: 27, tos_blocks: [], }),
    },
    {
      header: { ..header, ls_type: AsExternal, length: 36, },
      body: AsExternal({
        network_mask: 0xffffff80L,
        e_bit: true,
        metric: 4,
        forwarding_address: 0xc0000211L,
        external_route_tag: 0xffffffffL,
        tos_blocks: [],
      }),
    },
    {
      header: { ..header, ls_type: Other(9), length: 24, },
      body: Unknown(b"\x00\x80\xaa\xff"),
    },
  ]
  let json = decode_result_json(
    Ok(
      LinkStateUpdate(
        {
          version: 2,
          packet_type: LinkStateUpdate,
          packet_length: 116,
          router_id: 0xc0000202L,
          area_id: 0,
          checksum: 0x42,
          auth_type: 0,
          authentication: b"\x00\x00\x00\x00\x00\x00\x00\x00",
        },
        { lsa_count: 3, lsas, },
      ),
    ),
  )
  assert_true(json.contains("\"lsa_count\":3"))
  assert_true(
    json.contains(
      "\"kind\":\"summary\",\"network_mask\":\"255.255.255.0\",\"metric\":27",
    ),
  )
  assert_true(
    json.contains(
      "\"e_bit\":true,\"metric\":4,\"forwarding_address\":\"192.0.2.17\",\"tag\":\"4294967295\"",
    ),
  )
  assert_true(json.contains("\"kind\":\"unknown\",\"raw_hex\":\"0080aaff\""))
}

///|
test "one stub LSU produces consistent packet, replay and single-area projections" {
  let router : @lsa.Lsa = {
    header: {
      ls_type: Router,
      ls_age: 4,
      options: 2,
      link_state_id: 0x01010101L,
      advertising_router: 0x01010101L,
      sequence: 0x80000001L,
      checksum: 0,
      length: 0,
    },
    body: Router({
      v_bit: false,
      e_bit: false,
      b_bit: false,
      links: [
        {
          kind: StubNetwork,
          link_id: 0xc6336400L,
          link_data: 0xffffff00L,
          metric: 33,
          tos_blocks: [],
        },
      ],
    }),
  }
  let wire = @packet.encode_packet(
    LinkStateUpdate(
      {
        version: 2,
        packet_type: LinkStateUpdate,
        packet_length: 64,
        router_id: 0x01010101L,
        area_id: 0,
        checksum: 0,
        auth_type: 0,
        authentication: b"\x00\x00\x00\x00\x00\x00\x00\x00",
      },
      { lsa_count: 1, lsas: [router], },
    ),
  )
  let packet = @packet.decode_packet(wire, @lsa.DecodeOptions::strict())
  assert_true(
    packet_json(packet).contains("\"kind\":\"stub_network\",\"metric\":33"),
  )
  let replay = @replay.replay([wire, wire], 0x01010101L, false, fn(_, _) {
    0xc6336401L
  })
  let text = replay_json(replay)
  assert_true(
    text.contains("\"installed\":1,\"replaced\":0,\"duplicates\":1,\"older\":0"),
  )
  let spf = spf_json(
    @spf.compute_spf(replay.table.areas[0].db, 0x01010101L, fn(_, _) {
      0xc6336401L
    }),
  )
  assert_true(
    spf.contains(
      "\"vertices\":[{\"kind\":\"router\",\"id\":\"1.1.1.1\",\"distance\":0}]",
    ),
  )
  for result in [spf, text] {
    assert_true(
      result.contains(
        "\"destination\":\"198.51.100.0\",\"mask\":\"255.255.255.0\"",
      ),
    )
    assert_true(result.contains("\"cost\":33"))
    assert_true(result.contains("\"interface\":\"198.51.100.1\""))
  }
  let network = lsa_json({
    header: {
      ..router.header,
      ls_type: Network,
      link_state_id: 0xc6336401L,
      length: 32,
    },
    body: Network({
      network_mask: 0xffffff00L,
      attached_routers: [0x01010101L, 0x02020202L],
    }),
  })
  assert_true(
    network.contains("\"attached_routers\":[\"1.1.1.1\",\"2.2.2.2\"]"),
  )
}
