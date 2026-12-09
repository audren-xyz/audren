use std::path::{Path, PathBuf};

use audren_circuits::{
    compressed_pk_size, count_constraints, generate_dev_joinsplit_keys,
    joinsplit::JoinSplitRedundantForestCircuit, serialize_pk_compressed,
    serialize_pk_uncompressed, solana_export::render_vk_generated_rs, uncompressed_pk_size,
};
use audren_core::poseidon2::RC3_RAW_BE;
use sha2::{Digest, Sha256};

fn resolve_normalized_path(raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if let Ok(canon) = std::fs::canonicalize(p) {
        return canon;
    }
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    // Lexical cleanup of `.` and `..` BEFORE finding the existing ancestor so nonexistent
    // `a/../b` suffixes cannot evade canonicalization.
    let mut cleaned = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                cleaned.pop();
            }
            other => cleaned.push(other.as_os_str()),
        }
    }
    let mut cur = cleaned.as_path();
    let mut tail = Vec::new();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        }
        match cur.parent() {
            Some(parent) => cur = parent,
            None => break,
        }
    }
    let mut base = std::fs::canonicalize(cur).unwrap_or_else(|_| cur.to_path_buf());
    for seg in tail.into_iter().rev() {
        base.push(seg);
    }
    base
}

fn guard_canonical_paths(destinations: &[&str], force_canonical: bool) {
    if force_canonical {
        return;
    }
    let protected_rel = [
        "program/src/vk_generated.rs",
        "ceremony/transcript.json",
        "crates/audren-circuits/params/audren_joinsplit.pk",
        "packages/sdk/wasm/audren_joinsplit.pk",
        "packages/sdk/wasm/audren_joinsplit.upk",
        "apps/web/public/wasm/audren_joinsplit.pk",
        "apps/web/public/wasm/audren_joinsplit.upk",
    ];
    let protected_resolved: Vec<String> = protected_rel
        .iter()
        .map(|rel| resolve_normalized_path(rel).to_string_lossy().to_ascii_lowercase())
        .collect();
    for dst in destinations {
        let norm = resolve_normalized_path(dst).to_string_lossy().to_ascii_lowercase();
        let matches_protected = protected_resolved.iter().any(|p| p == &norm)
            || protected_rel
                .iter()
                .any(|rel| norm.ends_with(&format!("/{}", rel.to_ascii_lowercase())));
        if matches_protected {
            eprintln!(
                "ERROR: refusing to overwrite canonical ceremony artifact '{dst}' with gen_vk.\n\
                 Use `ceremony finalize` / `ceremony export --phase1 ...` for production artifacts, or pass `--allow-overwrite-canonical-dev` explicitly."
            );
            std::process::exit(1);
        }
    }
}

fn dump_ts_poseidon(out_path: &str, force_canonical: bool) {
    guard_canonical_paths(&[out_path], force_canonical);
    let mut out = String::new();
    out.push_str("// Auto-generated exact HorizenLabs POSEIDON2_BLS_3_PARAMS (t=3, d=5, R_F=8, R_P=56)\n");
    out.push_str("// over BLS12-381 Fr. Generated directly from `audren-core::poseidon2::RC3_RAW_BE`.\n\n");
    out.push_str("export const POSEIDON2_BLS12_T3_FULL_ROUNDS = 8;\n");
    out.push_str("export const POSEIDON2_BLS12_T3_PARTIAL_ROUNDS = 56;\n");
    out.push_str("export const POSEIDON2_BLS12_T3_MAT_DIAG_M1 = [1n, 1n, 2n] as const;\n\n");
    out.push_str("export const POSEIDON2_BLS12_T3_RC: readonly bigint[] = [\n");
    for rc in &RC3_RAW_BE {
        let mut hex = String::with_capacity(67);
        hex.push_str("0x");
        for b in rc {
            hex.push_str(&format!("{b:02x}"));
        }
        hex.push('n');
        out.push_str(&format!("  {hex},\n"));
    }
    out.push_str("];\n");
    std::fs::write(out_path, out).expect("write poseidon-constants.ts");
    println!("Wrote HorizenLabs BLS12-381 Poseidon2(t=3) constants -> {out_path}");
}

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    let force_canonical = raw_args.iter().any(|a| a == "--allow-overwrite-canonical-dev");
    // Strip known flags before parsing mode & positional destinations so a flag can never be
    // misread as an output path.
    let args: Vec<String> = raw_args
        .into_iter()
        .filter(|a| a != "--allow-overwrite-canonical-dev")
        .collect();

    if args.get(1).map(String::as_str) == Some("--dump-ts-poseidon") {
        let out_path = args
            .get(2)
            .map(String::as_str)
            .unwrap_or("packages/sdk/src/poseidon-constants.ts");
        dump_ts_poseidon(out_path, force_canonical);
        return;
    }

    let (c, w, i) = count_constraints(JoinSplitRedundantForestCircuit::empty_for_setup());
    println!(
        "JoinSplitRedundantForestCircuit (unified H=26, 52 peaks + 17 scalars = 69 public inputs): {c} constraints | {w} witnesses | {i} instance vars | FFT=2^{}",
        (c + i).next_power_of_two().trailing_zeros()
    );

    if args.get(1).map(String::as_str) == Some("--dev-rotation-vk") {
        let out_vk = args
            .get(2)
            .cloned()
            .unwrap_or_else(|| "program/src/vk_rotation_test.rs".to_string());
        guard_canonical_paths(&[out_vk.as_str()], force_canonical);
        let (pk, vk) = generate_dev_joinsplit_keys([0xB1u8; 32]);
        let pk_bytes = serialize_pk_compressed(&pk);
        let pk_sha: [u8; 32] = Sha256::digest(&pk_bytes).into();
        let pk_sha_hex: String = pk_sha.iter().map(|b| format!("{b:02x}")).collect();
        let src = render_vk_generated_rs(
            &vk,
            &pk_sha_hex,
            "TEST-ONLY VK_ID=1 ROTATION FIXTURE (ONLY COMPILED UNDER --features test-vk-rotation)",
            false,
        );
        std::fs::write(&out_vk, src).expect("write vk_rotation_test.rs");
        println!("Wrote test-only VK_ID=1 rotation fixture ({out_vk}, sha256={pk_sha_hex})");
        return;
    }

    if args.get(1).map(String::as_str) == Some("--dev-setup") {
        let out_vk = args.get(2).cloned().unwrap_or_else(|| {
            eprintln!("ERROR: --dev-setup requires explicit output paths: gen_vk --dev-setup <out_vk> <out_pk> <out_upk>");
            std::process::exit(1);
        });
        let out_pk = args.get(3).cloned().unwrap_or_else(|| {
            eprintln!("ERROR: --dev-setup requires explicit output paths: gen_vk --dev-setup <out_vk> <out_pk> <out_upk>");
            std::process::exit(1);
        });
        let out_upk = args.get(4).cloned().unwrap_or_else(|| {
            eprintln!("ERROR: --dev-setup requires explicit output paths: gen_vk --dev-setup <out_vk> <out_pk> <out_upk>");
            std::process::exit(1);
        });
        guard_canonical_paths(&[out_vk.as_str(), out_pk.as_str(), out_upk.as_str()], force_canonical);
        let (pk, vk) = generate_dev_joinsplit_keys([0xA2u8; 32]);
        let pk_bytes = serialize_pk_compressed(&pk);
        let pk_sha: [u8; 32] = Sha256::digest(&pk_bytes).into();
        let pk_sha_hex: String = pk_sha.iter().map(|b| format!("{b:02x}")).collect();
        let src = render_vk_generated_rs(
            &vk,
            &pk_sha_hex,
            "DISPOSABLE PHASE-1 DEV SETUP (NOT FOR PRODUCTION — REPLACED IN PHASE 2 CEREMONY)",
            false,
        );
        std::fs::write(&out_vk, src).expect("write vk_generated.rs");
        let p = PathBuf::from(&out_pk);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(&p, &pk_bytes).expect("write dev pk");
        let upk_bytes = serialize_pk_uncompressed(&pk);
        let upk_sha: [u8; 32] = Sha256::digest(&upk_bytes).into();
        let upk_sha_hex: String = upk_sha.iter().map(|b| format!("{b:02x}")).collect();
        let up = PathBuf::from(&out_upk);
        if let Some(parent) = up.parent() {
            std::fs::create_dir_all(parent).ok();
        }
        std::fs::write(&up, &upk_bytes).expect("write dev upk");
        println!(
            "Wrote Phase-1 disposable dev VK ({out_vk}) & PK ({out_pk}, {} B, {:.2} MB, sha256={pk_sha_hex})",
            compressed_pk_size(&pk),
            pk_bytes.len() as f64 / 1_048_576.0
        );
        println!(
            "Wrote Phase-1 disposable dev UPK ({out_upk}, {} B, {:.2} MB, sha256={upk_sha_hex})",
            uncompressed_pk_size(&pk),
            upk_bytes.len() as f64 / 1_048_576.0
        );
        return;
    }

    eprintln!(
        "ERROR: gen_vk no longer exports production vk_generated.rs directly.\n\
         Use `cargo run --release -p audren-circuits --bin ceremony -- export ...` after verifying ceremony/transcript.json,\n\
         or pass `--dev-setup` / `--dev-rotation-vk` / `--dump-ts-poseidon` explicitly."
    );
    std::process::exit(1);
}
