///|
/// Command line entry point.
///
/// Subcommands:
///   decode-hex <hex>          decode one PDU from a hex string
///   decode-packet <file>      decode one PDU from a binary file
///   spf <fixture.json>        compute single-area SPF from a JSON LSDB fixture
///   multarea <fixture.json>   compute a multi-area routing table
///   replay <root> <file>     compute routes from an ordered array of PDUs
///   acceptance [--out path | --check path]
///
/// Decode verdicts (including protocol errors) use JSON on stdout and exit 0.
/// I/O failures, invalid fixtures or failed acceptance exit 1. Usage exits 2.
fn main {
  let args = @env.args()
  if args.length() < 2 {
    usage()
    @env.exit(2)
  }
  let command = args[1]
  match command {
    "decode-hex" =>
      if args.length() != 3 {
        fail_usage("decode-hex requires a hex string")
      } else {
        run_decode_hex(args[2])
      }
    "decode-packet" =>
      if args.length() != 3 {
        fail_usage("decode-packet requires a file path")
      } else {
        run_decode_file(args[2])
      }
    "spf" =>
      if args.length() != 3 {
        fail_usage("spf requires a fixture path")
      } else {
        run_spf(args[2])
      }
    "multarea" =>
      if args.length() != 3 {
        fail_usage("multarea requires a fixture path")
      } else {
        run_multarea(args[2])
      }
    "replay" =>
      if args.length() != 4 {
        fail_usage("replay requires a root router ID and a JSON path")
      } else {
        run_replay(args[2], args[3])
      }
    "acceptance" => run_acceptance(args)
    _ => fail_usage("unknown command: " + command)
  }
}

///|
fn usage() -> Unit {
  println("moonospf <command> [args]")
  println("  decode-hex <hex>")
  println("  decode-packet <file>")
  println("  spf <fixture.json>")
  println("  multarea <fixture.json>")
  println("  replay <root> <file>")
  println("  acceptance [--out <path> | --check <path>]")
}

///|
fn fail_usage(message : String) -> Unit {
  eprintln("error: " + message)
  usage()
  @env.exit(2)
}

///|
fn run_decode_hex(hex : String) -> Unit {
  match @bytes.from_hex(hex) {
    None => {
      eprintln("error: malformed hex input")
      @env.exit(1)
    }
    Some(bytes) => {
      let result = Ok(
        @packet.decode_packet(bytes, @lsa.DecodeOptions::strict()),
      ) catch {
        error => Err(error)
      }
      println(@report.decode_result_json(result))
    }
  }
}

///|
async fn run_decode_file(path : String) -> Unit {
  let bytes = Some(@fs.read_binary(path)) catch { _ => None }
  match bytes {
    None => {
      eprintln("error: cannot read " + path)
      @env.exit(1)
    }
    Some(bytes) => {
      let result = Ok(
        @packet.decode_packet(bytes, @lsa.DecodeOptions::strict()),
      ) catch {
        error => Err(error)
      }
      println(@report.decode_result_json(result))
    }
  }
}

///|
async fn run_spf(path : String) -> Unit {
  let text = Some(@fs.read_text(path)) catch { _ => None }
  match text {
    None => {
      eprintln("error: cannot read " + path)
      @env.exit(1)
    }
    Some(text) =>
      match @spf_fixture.parse_spf_fixture(text) {
        Err(message) => {
          eprintln("error: " + message)
          @env.exit(1)
        }
        Ok((db, root)) => {
          let result = Ok(@spf.compute_spf(db, root, fn(_root, _peer) { 0L })) catch {
            error => Err(error)
          }
          match result {
            Ok(value) => println(@report.spf_json(value))
            Err(error) => {
              eprintln("error: " + error.message())
              println(
                "{\"ok\":false,\"error\":{\"code\":" +
                @json.json_escape(error.code()) +
                ",\"field\":" +
                @json.json_escape(error.field_name()) +
                "}}",
              )
              @env.exit(1)
            }
          }
        }
      }
  }
}

///|
async fn run_multarea(path : String) -> Unit {
  let text = Some(@fs.read_text(path)) catch { _ => None }
  match text {
    None => {
      eprintln("error: cannot read " + path)
      @env.exit(1)
    }
    Some(text) =>
      match @spf_fixture.parse_multarea_fixture(text) {
        Err(message) => {
          eprintln("error: " + message)
          @env.exit(1)
        }
        Ok((areas, root, compatible)) => {
          let result = Ok(
            @spf.RouteTable::compute(areas, root, compatible, fn(_r, _p) { 0L }),
          ) catch {
            error => Err(error)
          }
          match result {
            Ok(table) => println(@report.multarea_json(table))
            Err(error) => {
              eprintln("error: " + error.message())
              println(
                "{\"ok\":false,\"error\":{\"code\":" +
                @json.json_escape(error.code()) +
                ",\"field\":" +
                @json.json_escape(error.field_name()) +
                "}}",
              )
              @env.exit(1)
            }
          }
        }
      }
  }
}

///|
async fn run_replay(router : String, path : String) -> Unit {
  let root = match @bytes.parse_dotted_quad(router) {
    Some(value) => value
    None => {
      fail_usage("invalid root router ID")
      return
    }
  }
  let text = @fs.read_text(path) catch {
    _ => {
      eprintln("error: cannot read " + path)
      @env.exit(1)
    }
  }
  let result = @replay.replay(@replay.parse_capture(text), root, false, fn(
    _,
    _,
  ) {
    0L
  }) catch {
    error => {
      eprintln("error: " + error.message())
      @env.exit(1)
    }
  }
  println(@report.replay_json(result))
}

///|
async fn run_acceptance(args : Array[String]) -> Unit {
  let mut out_path : String? = None
  let mut check_path : String? = None
  let mut index = 2
  while index < args.length() {
    if args[index] == "--out" && out_path is None && index + 1 < args.length() {
      out_path = Some(args[index + 1])
      index = index + 2
    } else if args[index] == "--check" &&
      check_path is None &&
      index + 1 < args.length() {
      check_path = Some(args[index + 1])
      index = index + 2
    } else {
      eprintln("error: unknown acceptance argument: " + args[index])
      @env.exit(2)
    }
  }
  if out_path is Some(_) && check_path is Some(_) {
    fail_usage("acceptance --out and --check are separate operations")
  }
  let report = @acceptance.run_all_files(load_fixtures("fixtures"))
  let json = @acceptance.report_json(report)
  println(json)
  if report.fail > 0 {
    eprintln("error: " + report.fail.to_string() + " failed cases")
    @env.exit(1)
  }
  match out_path {
    Some(path) =>
      @fs.write_text(path, json) catch {
        _ => {
          eprintln("error: cannot write " + path)
          @env.exit(1)
        }
      }
    None => ()
  }
  match check_path {
    Some(path) => {
      let existing = Some(@fs.read_text(path)) catch { _ => None }
      match existing {
        Some(text) =>
          if text == json {
            eprintln("check: report matches " + path)
          } else {
            eprintln("check: report differs from " + path)
            @env.exit(1)
          }
        None => {
          eprintln("check: cannot read " + path)
          @env.exit(1)
        }
      }
    }
    None => ()
  }
}

///|
/// Loads every `*.json` fixture under `dir` in sorted name order. File access
/// lives here, not in the acceptance package, so the runner stays portable.
async fn load_fixtures(dir : String) -> Array[(String, String)] {
  let result : Array[(String, String)] = []
  collect_fixtures(dir, result) catch {
    error => {
      eprintln("error: cannot collect fixtures: " + error.to_string())
      @env.exit(1)
    }
  }
  sort_entries(result)
  result
}

///|
/// Recursively collects `*.json` fixtures. Directory names are kept relative to
/// the fixtures root so a case id can identify its file without an absolute path.
async fn collect_fixtures(
  dir : String,
  result : Array[(String, String)],
) -> Unit {
  let names = @fs.readdir(dir)
  for name in names {
    let path = dir + "/" + name
    if name.has_suffix(".json") {
      let text = @fs.read_text(path)
      result.push((path, text))
    } else {
      let kind = @fs.kind(path)
      if kind == @fs.FileKind::Directory {
        collect_fixtures(path, result)
      }
    }
  }
}

///|
fn sort_entries(values : Array[(String, String)]) -> Unit {
  for i in 1..<values.length() {
    let mut j = i
    while j > 0 && values[j - 1].0 > values[j].0 {
      let tmp = values[j - 1]
      values.set(j - 1, values[j])
      values.set(j, tmp)
      j = j - 1
    }
  }
}

///|
