fn main() {
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
        && std::env::var("PROFILE").as_deref() == Ok("release")
    {
        println!("cargo:rustc-link-arg-bin=aletheia-app=/Brepro");
        println!("cargo:rustc-link-arg-bin=aletheia-app=/PDBALTPATH:%_PDB%");
    }

    let manifest = tauri_build::AppManifest::new().commands(&[
        "pick_input",
        "parse_pe",
        "cancel_static",
        "analyze",
        "open_project",
        "open_recovered_attachment",
        "save_project",
        "export_project_annotations",
        "disasm_at",
        "arm64_at",
        "decompile_at",
        "backend_decompilation_at",
        "pe_metadata_at",
        "pe_triage_at",
        "image_strings_at",
        "yara_rules_at",
        "capa_report_at",
        "drcov_at",
        "backend_annotations_at",
        "export_stix_evidence",
        "pdb_symbols_at",
        "pdb_types_at",
        "library_functions_at",
        "function_fingerprints_at",
        "sample_bytes",
        "run_unpack",
        "export_recovered_capture",
        "engine_info",
    ]);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("build the desktop command permissions");
}
