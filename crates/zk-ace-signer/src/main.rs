//! Zero-network air-gapped offline CLI signer for ZK-ACE v2 (SPHINCS- C7 & M-of-N Multisig).
//!
//! Security properties:
//! - Never opens sockets or performs network I/O.
//! - Reads recovery phrases strictly from stdin (never CLI argv, avoiding `ps` / shell history leaks).
//! - Explicitly zeroizes mnemonic input buffers and keypairs immediately after use.

use std::env;
use std::fs;
use std::io::{self, Read};
use std::process;

use zeroize::Zeroize;
use zk_ace_signer::{
    assemble_multisig_signature, compute_multisig_commitment, normalize_mnemonic,
    sign_request_with_keypair, sort_and_validate_commitments, SignedBundle, SigningRequest,
};
use zk_ace_sphincs::SphincsKeypair;

fn usage() {
    eprintln!(
        "zk-ace-signer (ZK-ACE v2 Air-Gapped Offline SPHINCS- C7 Signer)\n\n\
         COMMANDS:\n\
           commitment\n\
               Read 24-word BIP-39 phrase from stdin and print ONLY the public 32B idCom.\n\n\
           multisig-id <threshold> <signer1> <signer2> [signer3 ...]\n\
               Sort & validate up to 16 signer commitments and print canonical M-of-N idCom JSON.\n\n\
           sign-request <request.json> [output-bundle.json]\n\
               Display transaction summary, read 24-word phrase from stdin, sign offline, and emit\n\
               a public SignedBundle JSON (never exports secrets).\n\n\
           assemble-multisig <request.json> <bundle1.json> <bundle2.json> [...]\n\
               Verify all M partial signatures locally and output the exact PqMultisigValidator\n\
               0x-prefixed calldata signature hex."
    );
}

fn read_mnemonic_from_stdin() -> Result<SphincsKeypair, String> {
    eprintln!("Enter 24-word BIP-39 recovery phrase on stdin (then Ctrl-D):");
    let mut raw = String::new();
    io::stdin()
        .read_to_string(&mut raw)
        .map_err(|e| format!("Failed reading stdin: {e}"))?;
    let mut norm = normalize_mnemonic(&raw);
    raw.zeroize();
    if norm.split_whitespace().count() < 12 {
        norm.zeroize();
        return Err("Recovery phrase appears empty or too short (< 12 words)".into());
    }
    let res = SphincsKeypair::from_mnemonic(&norm);
    norm.zeroize();
    res
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return Err("Missing command".into());
    }

    match args[1].as_str() {
        "commitment" => {
            let kp = read_mnemonic_from_stdin()?;
            println!("0x{}", hex::encode(kp.commitment()));
            Ok(())
        }
        "multisig-id" => {
            if args.len() < 4 {
                return Err("Usage: zk-ace-signer multisig-id <threshold> <com1> [com2 ...]".into());
            }
            let threshold: u8 = args[2]
                .parse()
                .map_err(|_| format!("Invalid threshold '{}'", args[2]))?;
            let sorted = sort_and_validate_commitments(&args[3..])?;
            let id_com = compute_multisig_commitment(threshold, &sorted)?;
            let out = serde_json::json!({
                "threshold": threshold,
                "numSigners": sorted.len(),
                "multisigCommitment": format!("0x{}", hex::encode(id_com)),
                "sortedSigners": sorted.iter().map(|c| format!("0x{}", hex::encode(c))).collect::<Vec<_>>(),
            });
            println!("{}", serde_json::to_string_pretty(&out).unwrap());
            Ok(())
        }
        "sign-request" => {
            if args.len() < 3 {
                return Err("Usage: zk-ace-signer sign-request <request.json> [out.json]".into());
            }
            let req_text = fs::read_to_string(&args[2])
                .map_err(|e| format!("Failed reading {}: {e}", args[2]))?;
            let req: SigningRequest = serde_json::from_str(&req_text)
                .map_err(|e| format!("Invalid SigningRequest JSON: {e}"))?;

            eprintln!("=== ZK-ACE v2 OFFLINE SIGNING REQUEST ===");
            eprintln!("  Kind:         {:?}", req.kind);
            eprintln!("  Chain ID:     {}", req.chain_id);
            eprintln!("  Vault:        {}", req.vault_address);
            eprintln!("  Guardian:     {}", req.guardian);
            eprintln!("  Auth Epoch:   {}", req.auth_epoch);
            if let Some(n) = req.zk_nonce {
                eprintln!("  zkNonce:      {}", n);
            }
            eprintln!("  Digest:       {}", req.digest);
            if let Some(ref s) = req.summary {
                eprintln!("  Summary:      {}", s);
            }
            if let Some(ref ms) = req.multisig {
                eprintln!("  Multisig:     {}-of-{}", ms.threshold, ms.signers.len());
            }
            eprintln!("=========================================");

            let kp = read_mnemonic_from_stdin()?;
            let bundle = sign_request_with_keypair(&kp, &req)?;
            let json = serde_json::to_string_pretty(&bundle).unwrap();
            if args.len() >= 4 {
                fs::write(&args[3], &json)
                    .map_err(|e| format!("Failed writing {}: {e}", args[3]))?;
                eprintln!("Wrote public SignedBundle to {}", args[3]);
            } else {
                println!("{json}");
            }
            Ok(())
        }
        "assemble-multisig" => {
            if args.len() < 4 {
                return Err(
                    "Usage: zk-ace-signer assemble-multisig <request.json> <bundle1.json> [bundle2.json ...]"
                        .into(),
                );
            }
            let req_text = fs::read_to_string(&args[2])
                .map_err(|e| format!("Failed reading {}: {e}", args[2]))?;
            let req: SigningRequest = serde_json::from_str(&req_text)
                .map_err(|e| format!("Invalid SigningRequest JSON: {e}"))?;

            let mut bundles = Vec::with_capacity(args.len() - 3);
            for path in &args[3..] {
                let txt = fs::read_to_string(path)
                    .map_err(|e| format!("Failed reading {path}: {e}"))?;
                let b: SignedBundle = serde_json::from_str(&txt)
                    .map_err(|e| format!("Invalid SignedBundle JSON in {path}: {e}"))?;
                bundles.push(b);
            }
            let assembled = assemble_multisig_signature(&req, &bundles)?;
            println!("0x{}", hex::encode(assembled));
            Ok(())
        }
        "-h" | "--help" | "help" => {
            usage();
            Ok(())
        }
        other => {
            usage();
            Err(format!("Unknown command '{other}'"))
        }
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("ERROR: {err}");
        process::exit(1);
    }
}
