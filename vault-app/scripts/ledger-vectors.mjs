// Offline display test inputs only. No device, RPC, keys or signatures.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { decodeFunctionData, encodeFunctionData, hashTypedData } from 'viem';
import { readArtifact } from './artifacts-v2.mjs';

function descriptor(name) {
  return JSON.parse(readFileSync(new URL('../../erc7730/registry/zkace/' + name + '.json', import.meta.url)));
}

function sample({ name, type, components }, variant) {
  if (type === 'tuple[]') return variant === 'empty' ? [] : ['standard','empty'].map(v =>
    Object.fromEntries(components.map(c => [c.name, sample(c, v)])));
  if (type === 'bool') return variant !== 'empty';
  if (type === 'address') return '0x' + (variant === 'empty' ? '2' : '1').repeat(40);
  if (type === 'bytes32') return '0x' + 'ab'.repeat(32);
  if (type === 'bytes') return variant === 'empty' ? '0x' : '0x12345678';
  if (name === 'operation') return variant === 'delegate' ? 1 : 0;
  if (type === 'uint64' || type === 'uint256') return variant === 'empty' ? 0n : 9007199254740993n;
  throw new Error('No review sample for ' + type);
}

export function vectors() {
  const calls = [], messages = [];
  for (const name of ['ZkAceSafeGuard','ZkAceAccountV2']) {
    const abi = readArtifact(name).abi;
    const formats = descriptor('calldata-' + name).display.formats;
    for (const [signature, format] of Object.entries(formats)) {
      const functionName = signature.split('(')[0];
      const fn = abi.find(item => item.type === 'function' && item.name === functionName);
      const variants = fn.inputs.length ? ['standard','empty'] : ['standard'];
      if (functionName === 'approveAndExec') variants.push('delegate');
      for (const variant of variants) {
        const args = fn.inputs.map(arg => sample(arg, variant));
        const data = encodeFunctionData({ abi, functionName, args });
        const decoded = decodeFunctionData({ abi, data });
        if (decoded.functionName !== functionName ||
            encodeFunctionData({ abi, functionName, args: decoded.args }) !== data) throw Error(signature);
        const visible = format.fields.filter(f => f.visible === 'always').map(f => f.path);
        calls.push({ contract: name, functionName, variant, data, visible, args });
      }
    }
  }
  const { schemas, domain } = descriptor('eip712-ZkAceAccountV2').context.eip712;
  for (const { primaryType, types } of schemas) {
    const typed = { primaryType, types,
      domain: { ...domain, chainId: 42161, verifyingContract: '0x' + '4'.repeat(40) },
      message: Object.fromEntries(types[primaryType].map(arg => [arg.name, sample(arg, 'standard')])) };
    messages.push({ ...typed, digest: hashTypedData(typed) });
  }
  return { schema: 'zkace-ledger-inputs/1', scope: 'synthetic-offline', deviceTested: false, calls, messages };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  console.log(JSON.stringify(vectors(), (_, v) => typeof v === 'bigint' ? v.toString() : v, 2));
}
