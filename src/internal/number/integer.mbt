///|
/// Double can round a fractional JSON token to an integer (even to zero).
/// Count decimal places after shifting the decimal point by the exponent.
/// The JSON parser has already checked the grammar of the token.
pub fn exact_integer(repr : String?) -> Bool {
  guard repr is Some(text) else { return true }
  let mut fraction = false
  let mut places = 0
  let mut zeros = 0
  let mut nonzero = false
  let mut exponent = false
  let mut negative = false
  let mut shift = 0L
  for c in text {
    match c {
      'e' | 'E' => exponent = true
      '-' | '+' => negative = c == '-'
      '.' => fraction = true
      _ =>
        if exponent {
          if shift <= text.length().to_int64() {
            shift = shift * 10L + (c.to_int() - 48).to_int64()
          }
        } else {
          if fraction {
            places += 1
          }
          if c == '0' {
            zeros += 1
          } else {
            zeros = 0
            nonzero = true
          }
        }
    }
  }
  !nonzero ||
  (places - zeros).to_int64() <= (if negative { -shift } else { shift })
}
