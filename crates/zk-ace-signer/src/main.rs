//! Zero-network air-gapped offline CLI signer for ZK-ACE v2 (SPHINCS- C7 & M-of-N Multisig).
//!
//! Security properties:
//! - Never opens sockets or performs network I/O.
//! - Reads recovery phrases strictly from stdin (never CLI argv, avoiding `ps` / shell history leaks).
//! - Explicitly zeroizes mnemonic input buffers and keypairs immediately after use.

use std::env;
use std::fs;
use std::io::{self, IsTerminal, Read};
use std::process::{self, Command, Stdio};

use zeroize::Zeroize;
use zk_ace_signer::{
    assemble_multisig_signature, compute_multisig_commitment, normalize_mnemonic,
    resolve_signing_target, sign_request_with_keypair, sort_and_validate_commitments,
    validate_bip39_english, SignedBundle, SigningRequest,
};
use zk_ace_sphincs::SphincsKeypair;

fn usage() {
    eprintln!(
        "zk-ace-signer (ZK-ACE v2 Air-Gapped Offline SPHINCS- C7 Signer)\n\n\
         COMMANDS:\n\
           commitment [--allow-legacy-phrase]\n\
               Read a 12-24 word BIP-39 recovery phrase from stdin (wordlist + SHA-256 checksum\n\
               enforced by default; pass --allow-legacy-phrase to bypass) and print the public 32B idCom.\n\n\
           multisig-id <threshold> <signer1> [signer2 ...]\n\
               Sort & validate up to 16 signer commitments and print canonical M-of-N idCom JSON.\n\n\
           inspect-request <request.json>\n\
               Validate a public request and print the scoped signer input. No phrase or signature.\n\n\
           sign-request [--allow-legacy-phrase] <request.json> [output-bundle.json]\n\
               Show the digest and unverified summary, read the recovery phrase from stdin\n\
               (BIP-39 checksum enforced by default), sign offline and emit a public SignedBundle JSON.\n\n\
           assemble-multisig <request.json> <bundle1.json> [bundle2.json ...]\n\
               Verify all M partial signatures locally and output the exact PqMultisigValidator\n\
               0x-prefixed calldata signature hex."
    );
}

// Restore the original terminal state, including terminals that already had
// echo off. Never invite a user to type a phrase if suppression failed.
struct EchoGuard(String);

impl EchoGuard {
    fn suppress_if_tty() -> Result<Option<Self>, String> {
        if !io::stdin().is_terminal() {
            return Ok(None);
        }
        let unavailable = || "Cannot disable terminal echo. Use a supported terminal or non-interactive stdin.".to_string();
        let state = Command::new("stty")
            .arg("-g")
            .stdin(Stdio::inherit())
            .output()
            .map_err(|_| unavailable())?;
        let original = String::from_utf8(state.stdout).map_err(|_| unavailable())?;
        if !state.status.success() || original.trim().is_empty() {
            return Err(unavailable());
        }
        let guard = Self(original);
        if !Self::set("-echo") {
            return Err(unavailable());
        }
        Ok(Some(guard))
    }

    fn set(mode: &str) -> bool {
        Command::new("stty")
            .arg(mode)
            .stdin(Stdio::inherit())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if !Self::set(self.0.trim()) {
            eprintln!("Could not restore the terminal settings. Check terminal echo.");
        }
    }
}

fn read_mnemonic_from_stdin(allow_legacy_phrase: bool) -> Result<SphincsKeypair, String> {
    if allow_legacy_phrase {
        eprintln!("WARNING: --allow-legacy-phrase enabled (BIP-39 wordlist and checksum skipped).");
    }
    let tty_guard = EchoGuard::suppress_if_tty()?;
    if tty_guard.is_some() {
        let hint = if allow_legacy_phrase { "legacy" } else { "English BIP-39 (12, 15, 18, 21 or 24 words)" };
        eprintln!("Enter the {hint} recovery phrase with echo off. Press Enter, then Ctrl-D.");
    }
    let mut raw = String::new();
    let read_res = io::stdin().read_to_string(&mut raw);
    drop(tty_guard);
    if let Err(e) = read_res {
        raw.zeroize();
        return Err(format!("Failed reading stdin: {e}"));
    }
    let mut norm = normalize_mnemonic(&raw);
    raw.zeroize();
    if allow_legacy_phrase {
        if norm.split_whitespace().count() < 12 {
            norm.zeroize();
            return Err("Recovery phrase appears empty or too short (< 12 words)".into());
        }
    } else if let Err(err) = validate_bip39_english(&norm) {
        norm.zeroize();
        return Err(err);
    }
    let res = SphincsKeypair::from_mnemonic(&norm);
    norm.zeroize();
    res
}

fn read_request(file: &str) -> Result<SigningRequest, String> {
    let text = fs::read_to_string(file).map_err(|e| format!("Failed reading {file}: {e}"))?;
    serde_json::from_str(&text).map_err(|e| format!("Invalid SigningRequest JSON: {e}"))
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        usage();
        return Err("Missing command".into());
    }

    match args[1].as_str() {
        "commitment" => {
            let allow_legacy = match args.as_slice() {
                [_, _] => false,
                [_, _, flag] if flag == "--allow-legacy-phrase" => true,
                _ => return Err("Usage: zk-ace-signer commitment [--allow-legacy-phrase]".into()),
            };
            let kp = read_mnemonic_from_stdin(allow_legacy)?;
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
        "inspect-request" => {
            if args.len() != 3 {
                return Err("Usage: zk-ace-signer inspect-request <request.json>".into());
            }
            let req = read_request(&args[2])?;
            let (_, target, multisig) = resolve_signing_target(&req)?;
            // Keep every counter lossless in a JS consumer. Summaries are unverified.
            let view = serde_json::json!({
                "schema": "zkace-request-inspection/1",
                "requestSchema": req.schema,
                "kind": req.kind,
                "chainId": req.chain_id.to_string(),
                "vaultAddress": req.vault_address,
                "guardAddress": req.guard_address,
                "validatorAddress": req.validator_address,
                "guardian": req.guardian,
                "authEpoch": req.auth_epoch.to_string(),
                "zkNonce": req.zk_nonce.map(|v| v.to_string()),
                "digest": req.digest,
                "signerInput": format!("0x{}", hex::encode(target)),
                "multisigCommitment": multisig.map(|(id, _)| format!("0x{}", hex::encode(id))),
                "signed": false,
            });
            println!("{view}");
            Ok(())
        }
        "sign-request" => {
            let mut allow_legacy = false;
            let mut positional = Vec::new();
            for arg in &args[2..] {
                if arg == "--allow-legacy-phrase" {
                    allow_legacy = true;
                } else {
                    positional.push(arg.clone());
                }
            }
            if !(1..=2).contains(&positional.len()) {
                return Err("Usage: zk-ace-signer sign-request [--allow-legacy-phrase] <request.json> [out.json]".into());
            }
            if positional.get(1) == Some(&positional[0]) {
                return Err("Choose a separate output path for the signed bundle".into());
            }
            let req = read_request(&positional[0])?;
            let (_, signing_target, _) = resolve_signing_target(&req)?;
            eprintln!("=== ZK-ACE v2 OFFLINE SIGNING REQUEST ===");
            eprintln!("  Kind:         {:?}", req.kind);
            eprintln!("  Chain ID:     {}", req.chain_id);
            eprintln!("  Vault / Safe: {}", req.vault_address);
            if let Some(ref g) = req.guard_address {
                eprintln!("  Safe Guard:   {}", g);
            }
            if let Some(ref v) = req.validator_address {
                eprintln!("  Validator:    {}", v);
            }
            eprintln!("  Guardian:     {}", req.guardian);
            eprintln!("  Auth / PQ Ep: {}", req.auth_epoch);
            if let Some(n) = req.zk_nonce {
                eprintln!("  zkNonce:      {}", n);
            }
            eprintln!("  Digest:       {}", req.digest);
            eprintln!("  Signer input: 0x{}", hex::encode(signing_target));
            eprintln!("  Verify the digest independently. This tool cannot reconstruct the transaction from a summary.");
            if let Some(ref s) = req.summary {
                eprintln!("  Supplied summary (unverified): {:?}", s);
            }
            if let Some(ref ms) = req.multisig {
                eprintln!("  Multisig:     {}-of-{}", ms.threshold, ms.signers.len());
            }
            eprintln!("=========================================");

            let kp = read_mnemonic_from_stdin(allow_legacy)?;
            let bundle = sign_request_with_keypair(&kp, &req)?;
            let json = serde_json::to_string_pretty(&bundle).unwrap();
            if positional.len() >= 2 {
                fs::write(&positional[1], &json)
                    .map_err(|e| format!("Failed writing {}: {e}", positional[1]))?;
                eprintln!("Wrote public SignedBundle to {}", positional[1]);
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
