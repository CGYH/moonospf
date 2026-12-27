///|
/// Constructed RFC 2328 A.3.2 Hello from 1.1.1.1, area 0, no neighbors.
fn main {
  let hex = "0201002c010101010000000075b900000000000000000000ffffffc00009021100000024c000020bc000020c"
  let data = @bytes.from_hex(hex).unwrap()
  let packet = @packet.decode_packet(data, @lsa.DecodeOptions::strict()) catch {
    error => abort(error.message())
  }
  let encoded = @packet.encode_packet(packet) catch {
    error => abort(error.message())
  }
  if encoded != data {
    abort("round trip failed")
  }
  println(
    packet.type_name() + " " + @bytes.dotted_quad(packet.header().router_id),
  )
}
