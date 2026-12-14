import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeDeployData, getCreate2Address, keccak256, toHex } from 'viem';
import { ENTRY_POINT_V07, CREATE2_DEPLOYER, V2_CONTRACTS, EXPECTED_CODE_HASHES } from './contracts-v2.mjs';

const root = fileURLToPath(new URL('../../', import.meta.url));
export function readArtifact(name) {
  const out = resolve(root, process.env.FOUNDRY_OUT || 'contracts/out');
  const art = JSON.parse(readFileSync(resolve(out, name + '.sol', name + '.json'), 'utf8'));
  const { settings, compiler } = art.metadata;
  if (settings.evmVersion !== 'prague' || !compiler.version.startsWith('0.8.28+')
    || !settings.viaIR || !settings.optimizer.enabled || settings.optimizer.runs !== 200) {
    throw new Error('Unexpected compiler profile for ' + name);
  }
  return art;
}

// The constructor arguments for these two contracts are also their immutable
// fields in declaration order. Fail on any change to the expected layout.
function runtime(art, args) {
  const bytes = Buffer.from(art.deployedBytecode.object.slice(2), 'hex');
  const refs = Object.values(art.deployedBytecode.immutableReferences ?? {});
  if (refs.length !== args.length) throw new Error('Unexpected immutable layout');
  refs.forEach((locations, i) => {
    const word = Buffer.from(BigInt(args[i]).toString(16).padStart(64, '0'), 'hex');
    for (const { start, length } of locations) {
      if (length !== 32 || word.copy(bytes, start) !== 32) throw new Error('Invalid immutable reference');
    }
  });
  return bytes;
}

export function accountRuntime() {
  return runtime(readArtifact('ZkAceAccountV2'), [ENTRY_POINT_V07]);
}

export function accountRuntimeHash() {
  return keccak256(accountRuntime());
}

export function verifiedArtifacts() {
  const sphincs = V2_CONTRACTS.sphincsC7Validator;
  const specs = [
    ['sphincsC7Validator', 'SphincsC7Validator', []],
    ['starkVerifierV2', 'StarkVerifierV2', []],
    ['factoryV2', 'ZkAceAccountFactoryV2', [ENTRY_POINT_V07, sphincs]],
    ['pqMultisigValidator', 'PqMultisigValidator', [sphincs, 3704n]],
    ['zkAceSafeGuard', 'ZkAceSafeGuard', []],
  ];
  const account = readArtifact('ZkAceAccountV2');
  const accountHash = accountRuntimeHash();
  const chainSource = readFileSync(resolve(root, 'vault-app/src/chains.ts'), 'utf8');
  if (!chainSource.includes("ACCOUNT_RUNTIME_HASH: Hex = '" + accountHash + "'")) {
    throw new Error('Account runtime does not match the vault import check');
  }
  const embedded = readFileSync(resolve(root, 'vault-app/src/account-bytecode.ts'), 'utf8');
  if (!embedded.includes("'" + account.bytecode.object + "'")) {
    throw new Error('Embedded account creation code differs from the build');
  }
  return specs.map(([key, label, args]) => {
    const art = readArtifact(label);
    const salt = keccak256(toHex('ZK-ACE:v2:' + label));
    const initCode = encodeDeployData({ abi: art.abi, bytecode: art.bytecode.object, args });
    const address = getCreate2Address({ from: CREATE2_DEPLOYER, salt, bytecode: initCode });
    const hash = keccak256(runtime(art, args));
    if (address.toLowerCase() !== V2_CONTRACTS[key].toLowerCase() || hash !== EXPECTED_CODE_HASHES[key]) {
      throw new Error('Address or runtime hash mismatch for ' + label + '. Check build inputs.');
    }
    return { key, label, salt, initCode, address, hash };
  });
}
