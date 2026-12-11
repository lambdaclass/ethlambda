//! Both outputs from a dump of this test process, symbolized against its own
//! binary. Linux only: that is where jemalloc writes the memory map, and
//! where `/proc/self/maps` exists to stand in for it.
#![cfg(target_os = "linux")]

use std::io::Read;

use heap_profile::{
    dump::HeapDump,
    flamegraph, pprof,
    symbols::{Symbolizer, parse_build_id},
};
use object::Object;
use prost::Message;

#[inline(never)]
fn heap_profile_outer_marker() -> u64 {
    std::hint::black_box(heap_profile_inner_marker() + 1)
}

#[inline(never)]
fn heap_profile_inner_marker() -> u64 {
    std::hint::black_box(1)
}

/// A dump with one stack, `outer` calling `inner`, plus this process's map.
fn dump() -> HeapDump {
    std::hint::black_box(heap_profile_outer_marker());
    // Return addresses: one past a point inside each function.
    let outer = heap_profile_outer_marker as *const () as usize + 1;
    let inner = heap_profile_inner_marker as *const () as usize + 1;
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let text = format!(
        "heap_v2/524288\n  t*: 1: 1048576 [0: 0]\n\
         @ {inner:#x} {outer:#x}\n  t*: 1: 1048576 [0: 0]\n\n\
         MAPPED_LIBRARIES:\n{maps}"
    );
    HeapDump::parse(text.as_bytes()).unwrap()
}

fn symbolizer(dump: &HeapDump) -> Symbolizer {
    Symbolizer::new(&dump.maps, &std::env::current_exe().unwrap(), None, None).unwrap()
}

fn decode(encoded: &[u8]) -> pprof::Profile {
    let mut raw = Vec::new();
    flate2::read::GzDecoder::new(encoded)
        .read_to_end(&mut raw)
        .unwrap();
    pprof::Profile::decode(&raw[..]).unwrap()
}

#[test]
fn the_pprof_profile_names_the_sampled_functions() {
    let dump = dump();
    let profile = decode(&pprof::encode(&pprof::build(&dump, &mut symbolizer(&dump))));

    assert_eq!(profile.sample.len(), 1);
    let sample = &profile.sample[0];
    assert!(sample.value[0] >= 1048576);

    // Innermost location first.
    let name_of = |location_id: u64| {
        let location = &profile.location[location_id as usize - 1];
        let function_id = location.line.last().unwrap().function_id;
        let function = &profile.function[function_id as usize - 1];
        profile.string_table[function.name as usize].clone()
    };
    let names: Vec<String> = sample.location_id.iter().map(|&id| name_of(id)).collect();
    assert!(names[0].contains("heap_profile_inner_marker"), "{names:?}");
    assert!(names[1].contains("heap_profile_outer_marker"), "{names:?}");
    assert_eq!(profile.location[0].mapping_id, 1, "the binary is mapping 1");
    // The dump names no build, so an unchecked binary's ID is left out.
    assert_eq!(profile.mapping[0].build_id, 0);
}

#[test]
fn a_checked_build_id_is_written_into_the_profile() {
    let dump = dump();
    let exe = std::env::current_exe().unwrap();
    let data = std::fs::read(&exe).unwrap();
    let own = object::File::parse(&*data).unwrap().build_id().unwrap();
    let own = own.expect("Linux toolchains link with a GNU build ID");
    let hex: String = own.iter().map(|byte| format!("{byte:02x}")).collect();
    let own = parse_build_id(&hex.to_uppercase()).unwrap();

    let mut symbolizer = Symbolizer::new(&dump.maps, &exe, None, Some(&own)).unwrap();
    let profile = decode(&pprof::encode(&pprof::build(&dump, &mut symbolizer)));
    let build_id = profile.mapping[0].build_id as usize;
    assert_eq!(profile.string_table[build_id], hex);
}

#[test]
fn the_flamegraph_stacks_outer_over_inner() {
    let dump = dump();
    let lines = flamegraph::folded(&dump, &mut symbolizer(&dump));

    assert_eq!(lines.len(), 1, "{lines:?}");
    let (stack, bytes) = lines[0].rsplit_once(' ').unwrap();
    assert!(bytes.parse::<i64>().unwrap() >= 1048576);
    let outer = stack.find("heap_profile_outer_marker").expect(stack);
    let inner = stack.find("heap_profile_inner_marker").expect(stack);
    assert!(outer < inner, "{stack}");

    let svg = flamegraph::render(&dump, &mut symbolizer(&dump)).unwrap();
    assert!(
        String::from_utf8(svg)
            .unwrap()
            .contains("heap_profile_inner_marker")
    );
}
