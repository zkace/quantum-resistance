// Offline only. No JSON-RPC client, signing or broadcast.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { getContractAddress, keccak256 } from 'viem';
import { verifiedArtifacts } from './artifacts-v2.mjs';
import { SENDER_CREATOR_V07, EXPECTED_SENDER_CREATOR_V07_HASH, CREATE2_DEPLOYER, ENTRY_POINT_V07, EXPECTED_CODE_HASHES } from './contracts-v2.mjs';

for (const { label, address, hash } of verifiedArtifacts()) console.log(label, address, hash);

if (getContractAddress({ from: ENTRY_POINT_V07, nonce: 1n }) !== SENDER_CREATOR_V07) {
  throw new Error('SenderCreator must match the canonical EntryPoint child address');
}

for (const [label, address, file, expected] of [
  ['EntryPointV07Fixture', ENTRY_POINT_V07, 'entrypoint-v07-runtime.hex', EXPECTED_CODE_HASHES.entryPointV07],
  ['SenderCreatorV07Fixture', SENDER_CREATOR_V07, 'sender-creator-v07-runtime.hex', EXPECTED_SENDER_CREATOR_V07_HASH],
  ['Create2DeployerFixture', CREATE2_DEPLOYER, 'create2-deployer-runtime.hex', EXPECTED_CODE_HASHES.create2Deployer],
]) {
  const code = readFileSync(fileURLToPath(new URL('./fixtures/' + file, import.meta.url)), 'utf8').trim();
  const hash = keccak256(code);
  if (hash.toLowerCase() !== expected.toLowerCase()) {
    throw new Error(`Offline fixture bytecode hash mismatch for ${label}: ${hash} !== ${expected}`);
  }
  console.log(label, address, hash);
}

console.log('Verified five CREATE2 predictions, runtime hashes, embedded account creation code and offline EntryPoint/CREATE2 fixtures.');
