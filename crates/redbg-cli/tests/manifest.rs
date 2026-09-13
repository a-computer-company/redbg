//! The tool manifest has to describe the commands that actually exist.
//!
//! It is generated from clap rather than written by hand, so the risk is not that it says
//! something false about one command — it is that the generator's assumptions stop holding
//! as commands are added. These check the assumptions.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    // Indexing a `serde_json::Value` yields `Null` rather than panicking, and a test that
    // reads a manifest is clearer for saying `m["tools"]`.
    clippy::indexing_slicing
)]

use std::path::Path;
use std::process::Command;

fn manifest() -> serde_json::Value {
    let exe = Path::new(env!("CARGO_BIN_EXE_redbg"));
    let out = Command::new(exe)
        .arg("mcp")
        .output()
        .expect("running redbg mcp");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("the manifest must be JSON")
}

#[test]
fn every_command_appears_with_a_description() {
    let m = manifest();
    let tools = m["tools"].as_array().unwrap();
    assert!(tools.len() > 20, "only {} tools", tools.len());

    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert!(
            !tool["description"].as_str().unwrap_or_default().is_empty(),
            "{name} has no description; give the command a doc comment"
        );
        // An argument with no description is a model guessing. The manifest is where that
        // shows up, which is the point of generating it from the same strings `--help` uses.
        for (arg, schema) in tool["inputSchema"]["properties"].as_object().unwrap() {
            assert!(
                !schema["description"]
                    .as_str()
                    .unwrap_or_default()
                    .is_empty(),
                "{name}.{arg} has no description; give the argument a doc comment"
            );
        }
    }
}

#[test]
fn the_invoke_block_only_names_arguments_that_exist() {
    let m = manifest();
    for tool in m["tools"].as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        let properties = tool["inputSchema"]["properties"].as_object().unwrap();
        let invoke = &tool["invoke"];

        for value in invoke["positional"].as_array().unwrap() {
            let arg = value.as_str().unwrap();
            assert!(
                properties.contains_key(arg),
                "{name}: positional {arg} is not an argument"
            );
        }
        for arg in invoke["flags"].as_object().unwrap().keys() {
            assert!(
                properties.contains_key(arg),
                "{name}: flag {arg} is not an argument"
            );
        }
        // Every named argument must be reachable: one that is in the schema but in neither
        // list is one a caller can pass and the runner will silently drop.
        let flags = invoke["flags"].as_object().unwrap();
        for arg in properties.keys() {
            let positional = invoke["positional"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v.as_str() == Some(arg));
            assert!(
                positional || flags.contains_key(arg),
                "{name}: {arg} is offered but the runner has no way to pass it"
            );
        }
    }
}

#[test]
fn the_manifest_names_the_binary_that_produced_it() {
    let m = manifest();
    // So a manifest generated here points at the redbg that generated it, rather than at
    // whatever happens to be on PATH wherever it is later read.
    let command = m["command"].as_str().unwrap();
    assert!(Path::new(command).exists(), "{command} does not exist");
    assert_eq!(m["schema"], "redbg.mcp.v1");
    assert!(
        m["instructions"].as_str().unwrap().contains("address"),
        "the orientation has to explain the address grammar"
    );
}
