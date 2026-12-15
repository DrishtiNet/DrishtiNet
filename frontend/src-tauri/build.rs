/*
 * [INPUT]: Uses the configured Rust compiler, Tauri configuration, and optional macOS rollback approval.
 * [OUTPUT]: Generates Tauri metadata, fixed command permissions, and the bounded policy bytes for native embedding.
 * [POS]: Acquires release-operator policy during the build. Native selection validates the embedded document.
 * [PROTOCOL]: Update this header on change, then check AGENTS.md
 */
use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
};

const ROLLBACK_TRUST_ENV: &str = "DRISHTI_ROLLBACK_TRUST_FILE";
const MAX_ROLLBACK_TRUST_BYTES: usize = 64 * 1024;
const EMPTY_ROLLBACK_TRUST: &[u8] = br#"{"version":1,"releases":[]}"#;

fn main() {
    require_stable_x64();
    if matches!(env::var("CARGO_CFG_TARGET_OS").as_deref(), Ok("macos")) {
        embed_rollback_trust();
        cc::Build::new()
            .file("src/pairing_camera.m")
            .flag("-fobjc-arc")
            .flag("-fblocks")
            .compile("drishtinet_pairing_camera");
        println!("cargo:rerun-if-changed=src/pairing_camera.m");
        println!("cargo:rustc-link-lib=framework=AVFoundation");
        println!("cargo:rustc-link-lib=framework=Foundation");
        println!("cargo:rustc-link-lib=framework=Security");
    }
    let app_manifest = tauri_build::AppManifest::new().commands(&[
        "runtime_status",
        "ai_ollama_status",
        "ai_ollama_configure",
        "ai_ollama_check",
        "ai_ollama_select_model",
        "ai_ollama_generate",
        "ai_ollama_propose",
        "ai_ollama_cancel",
        "ai_gemini_status",
        "ai_gemini_configure",
        "ai_gemini_set_credential",
        "ai_gemini_remove_credential",
        "ai_gemini_check",
        "ai_gemini_select_model",
        "ai_gemini_generate",
        "ai_gemini_cancel",
        "ai_openai_status",
        "ai_openai_configure",
        "ai_openai_set_credential",
        "ai_openai_remove_credential",
        "ai_openai_check",
        "ai_openai_select_model",
        "ai_openai_generate",
        "ai_openai_cancel",
        "ai_anthropic_status",
        "ai_anthropic_configure",
        "ai_anthropic_set_credential",
        "ai_anthropic_remove_credential",
        "ai_anthropic_check",
        "ai_anthropic_select_model",
        "ai_anthropic_generate",
        "ai_anthropic_cancel",
        "ai_groq_status",
        "ai_groq_configure",
        "ai_groq_set_credential",
        "ai_groq_remove_credential",
        "ai_groq_check",
        "ai_groq_select_model",
        "ai_groq_generate",
        "ai_groq_cancel",
        "ai_nvidia_status",
        "ai_nvidia_configure",
        "ai_nvidia_set_credential",
        "ai_nvidia_remove_credential",
        "ai_nvidia_check",
        "ai_nvidia_select_model",
        "ai_nvidia_generate",
        "ai_nvidia_cancel",
        "ai_custom_status",
        "ai_custom_configure",
        "ai_custom_set_credential",
        "ai_custom_remove_credential",
        "ai_custom_check",
        "ai_custom_select_model",
        "ai_custom_generate",
        "ai_custom_cancel",
        "desktop_capture_preview_status",
        "desktop_capture_preview",
        "desktop_capture_preview_cancel",
        "desktop_save_capture",
        "desktop_capture_history",
        "recovery_workspace_status",
        "recovery_select_workspace",
        "desktop_inventory",
        "desktop_graph",
        "desktop_analyze_url",
        "desktop_analyze_configuration",
        "desktop_intel_status",
        "desktop_prediction_status",
        "desktop_counter_shadow",
        "desktop_intel_catalog",
        "desktop_intel_import",
        "desktop_intel_rollback",
        "desktop_evidence_graph",
        "desktop_asset_detail",
        "desktop_review_asset_package",
        "desktop_record_asset_package_observation",
        "desktop_list_asset_package_observations",
        "desktop_check_asset_package_observation",
        "desktop_counterfactual_preview",
        "desktop_counterfactual_cancel",
        "desktop_save_advisory_review",
        "desktop_advisory_review_history",
        "desktop_save_topology_checkpoint",
        "desktop_list_topology_checkpoints",
        "desktop_read_topology_checkpoint",
        "desktop_forecast",
        "desktop_telemetry_history",
        "desktop_workspace_diagnostics",
        "desktop_export_diagnostics",
        "desktop_import_forecast",
        "desktop_export_report",
        "desktop_backup_export",
        "desktop_backup_recover",
        "desktop_import_legacy_copy",
        "monitor_capabilities",
        "monitor_status",
        "monitor_start",
        "monitor_pause",
        "monitor_pause_preview",
        "monitor_pause_confirm",
        "monitor_pause_cancel",
        "monitor_pause_check_audit",
        "monitor_revoke",
        "monitor_neighbors",
        "monitor_save_neighbors",
        "monitor_neighbor_history",
        "monitor_start_live_flow",
        "monitor_live_flow_status",
        "monitor_stop_live_flow",
        "monitor_live_flow_history",
        "pairing_interfaces",
        "pairing_status",
        "pairing_host",
        "pairing_join",
        "pairing_host_qr",
        "pairing_host_text",
        "pairing_join_qr",
        "pairing_join_camera",
        "pairing_join_text",
        "pairing_cancel",
        "pairing_list_peers",
        "endpoint_telemetry_listen",
        "endpoint_telemetry_connect",
        "endpoint_flow_listen",
        "endpoint_flow_connect",
        "danie_peer_flow_history",
        "danie_peer_counter_history",
        "danie_peer_flow_graph",
        "danie_fusion_shadow",
        "danie_fleet_coverage",
        "danie_peer_flow_twin",
        "endpoint_telemetry_status",
        "endpoint_telemetry_stop",
        "danie_peer_monitoring",
        "danie_peer_approve_host",
        "danie_reference_approve",
        "danie_list_incidents",
        "danie_incident_detail",
        "danie_incident_evidence",
        "danie_incident_review",
        "danie_model_status",
        "danie_model_change",
        "danie_training",
        "danie_evaluation_schedule",
        "danie_notification_permission",
        "danie_notification_open",
        "pairing_revoke_peer",
        "endpoint_rotation_listen",
        "endpoint_rotation_connect",
        "endpoint_rotation_cancel",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(app_manifest))
        .expect("failed to generate Tauri build metadata");
}

fn require_stable_x64() {
    if env::var("CARGO_CFG_TARGET_ARCH").as_deref() != Ok("x86_64") {
        return;
    }
    // SPAKE2 0.4 still selects dalek 4.1.3. Its affected AVX-512 path requires nightly.
    let compiler = env::var_os("RUSTC").expect("Cargo did not identify the Rust compiler");
    let version = Command::new(compiler).arg("--version").output().expect("cannot identify rustc");
    let release = std::str::from_utf8(&version.stdout).ok()
        .and_then(|version| version.split_whitespace().nth(1));
    assert!(
        version.status.success() && release.is_some_and(|version| !version.contains('-')),
        "DrishtiNet x86_64 requires stable Rust while SPAKE2 selects curve25519-dalek 4 (RUSTSEC-2026-0620)"
    );
}

fn embed_rollback_trust() {
    println!("cargo:rerun-if-env-changed={ROLLBACK_TRUST_ENV}");
    let mut policy = Vec::new();
    let bytes: &[u8] = match env::var(ROLLBACK_TRUST_ENV) {
        Err(env::VarError::NotPresent) => EMPTY_ROLLBACK_TRUST,
        Err(env::VarError::NotUnicode(_)) => panic!("invalid rollback trust input"),
        Ok(source) => {
            if source.is_empty()
                || source.trim() != source
                || source.chars().any(char::is_control)
            {
                panic!("invalid rollback trust input");
            }
            read_rollback_trust(Path::new(&source), &mut policy)
                .expect("could not read bounded rollback trust input");
            println!("cargo:rerun-if-changed={source}");
            &policy
        }
    };
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("missing Cargo output directory"));
    if fs::write(output.join("rollback-trust.json"), bytes).is_err() {
        panic!("could not write embedded rollback trust input");
    }
}

fn read_rollback_trust(path: &Path, bytes: &mut Vec<u8>) -> Result<(), ()> {
    if !fs::metadata(path).map_err(|_| ())?.is_file() {
        return Err(());
    }
    let file = fs::File::open(path).map_err(|_| ())?;
    if !file.metadata().map_err(|_| ())?.is_file() {
        return Err(());
    }
    file.take((MAX_ROLLBACK_TRUST_BYTES + 1) as u64)
        .read_to_end(bytes)
        .map_err(|_| ())?;
    if (1..=MAX_ROLLBACK_TRUST_BYTES).contains(&bytes.len()) {
        Ok(())
    } else {
        Err(())
    }
}
