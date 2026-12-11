///|
/// Minimal deterministic JSON writer.
///
/// Object keys are emitted in the order the caller supplies, arrays preserve
/// their order, and numbers are rendered with an explicit textual form. 64-bit
/// integers are rendered as decimal strings so that JavaScript and wasm-gc
/// consumers never lose precision.
pub(all) struct JsonBuilder {
  buf : StringBuilder
}

///|
pub fn JsonBuilder::new() -> JsonBuilder {
  { buf: StringBuilder(), }
}

///|
pub fn JsonBuilder::string(self : JsonBuilder, text : String) -> JsonBuilder {
  self.buf.write_string(json_escape(text))
  self
}

///|
pub fn JsonBuilder::number(self : JsonBuilder, value : Int32) -> JsonBuilder {
  self.buf.write_string(value.to_string())
  self
}

///|
pub fn JsonBuilder::int64(self : JsonBuilder, value : Int64) -> JsonBuilder {
  self.buf.write_char('"')
  self.buf.write_string(value.to_string())
  self.buf.write_char('"')
  self
}

///|
pub fn JsonBuilder::bool(self : JsonBuilder, value : Bool) -> JsonBuilder {
  self.buf.write_string(if value { "true" } else { "false" })
  self
}

///|
pub fn JsonBuilder::null(self : JsonBuilder) -> JsonBuilder {
  self.buf.write_string("null")
  self
}

///|
pub fn JsonBuilder::raw(self : JsonBuilder, text : String) -> JsonBuilder {
  self.buf.write_string(text)
  self
}

///|
pub fn JsonBuilder::to_string(self : JsonBuilder) -> String {
  self.buf.to_string()
}

///|
pub fn json_escape(text : String) -> String {
  let out = StringBuilder()
  let hex = "0123456789abcdef"
  out.write_char('"')
  for ch in text {
    match ch {
      '"' => out.write_string("\\\"")
      '\\' => out.write_string("\\\\")
      '\n' => out.write_string("\\n")
      '\r' => out.write_string("\\r")
      '\t' => out.write_string("\\t")
      _ => {
        let code = ch.to_int()
        if code < 0x20 {
          out.write_string("\\u00")
          out.write_char(hex.at(code / 16).unsafe_to_char())
          out.write_char(hex.at(code % 16).unsafe_to_char())
        } else {
          out.write_char(ch)
        }
      }
    }
  }
  out.write_char('"')
  out.to_string()
}

///|
/// Renders an array of strings as a JSON array of strings.
pub fn json_string_array(values : Array[String]) -> String {
  let out = StringBuilder()
  out.write_char('[')
  for index in 0..<values.length() {
    if index > 0 {
      out.write_char(',')
    }
    out.write_string(json_escape(values[index]))
  }
  out.write_char(']')
  out.to_string()
}
