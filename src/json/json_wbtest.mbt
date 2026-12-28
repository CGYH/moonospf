///|
test "quoted JSON data cannot inject keys, split lines or truncate control bytes" {
  let text = "a\",\"key\":\"b\\\n\t\r\u0000\u001f路由"
  assert_eq(
    json_escape(text),
    "\"a\\\",\\\"key\\\":\\\"b\\\\\\n\\t\\r\\u0000\\u001f路由\"",
  )
  assert_eq(json_string_array(["", "a,b", "a\"b"]), "[\"\",\"a,b\",\"a\\\"b\"]")
}

///|
test "JSON builder preserves integer precision, raw fragments and primitive types" {
  let out = JsonBuilder::new()
  ignore(
    out
    .raw("[")
    .int64(9223372036854775807L)
    .raw(",")
    .number(-1)
    .raw(",")
    .bool(false)
    .raw(",")
    .bool(true)
    .raw(",")
    .null()
    .raw(",")
    .string("null")
    .raw("]"),
  )
  assert_eq(
    out.to_string(),
    "[\"9223372036854775807\",-1,false,true,null,\"null\"]",
  )
}
