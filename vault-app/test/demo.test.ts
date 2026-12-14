import { readFileSync } from 'node:fs';
import { it, expect, vi } from 'vitest';
import { toHex, zeroAddress } from 'viem';
import { accountRuntime, verifiedArtifacts, readArtifact } from '../scripts/artifacts-v2.mjs';
import { V2_CONTRACTS, ENTRY_POINT_V07, SENDER_CREATOR_V07, CREATE2_DEPLOYER } from '../scripts/contracts-v2.mjs';
import { parseDemoArgs, checkNetwork, inspectContracts, demoState } from '../scripts/testnet-demo.mjs';

it('accepts only the four named testnets and keeps offline usage independent of transports', async () => {
  for (const [slug, id] of Object.entries({ arbitrum: 421614, base: 84532, optimism: 11155420, ethereum: 11155111 })) {
    const { chain } = parseDemoArgs(['check', slug, zeroAddress]);
    expect(chain.id).toBe(id);
    const client = { getChainId: async () => id, request: async () => 'anvil/1' };
    await expect(checkNetwork(client, chain, true)).resolves.toBeUndefined();
    await expect(checkNetwork({ ...client, request: async () => 'other' }, chain, true)).rejects.toThrow('Anvil');
    await expect(checkNetwork({ ...client, getChainId: async () => 1 }, chain, false)).rejects.toThrow('chain ID');
  }
  expect(parseDemoArgs(['offline'])).toEqual({ mode: 'offline' });
  for (const args of [[], ['check','mainnet'], ['check','base',''], ['demo','base',zeroAddress], ['offline','base']]) {
    expect(() => parseDemoArgs(args)).toThrow('Usage');
  }
});

it('checks all infrastructure fixtures and distinguishes missing contracts from mismatches', async () => {
  const fixture = (name: string) => readFileSync('scripts/fixtures/' + name + '-runtime.hex','utf8').trim();
  const codes = new Map([[ENTRY_POINT_V07, fixture('entrypoint-v07')], [SENDER_CREATOR_V07, fixture('sender-creator-v07')],
    [CREATE2_DEPLOYER, fixture('create2-deployer')]]);
  const client = { getCode: vi.fn(async ({address}) => codes.get(address)) };
  const artifacts = verifiedArtifacts();
  const plans = await inspectContracts(client, artifacts);
  expect(plans.map(p => p.key).sort()).toEqual(Object.keys(V2_CONTRACTS).sort());
  expect(plans.every(p => !p.exists)).toBe(true);
  const guard = artifacts.find(a => a.label === 'ZkAceSafeGuard')!;
  codes.set(guard.address, readArtifact(guard.label).deployedBytecode.object);
  expect((await inspectContracts(client, artifacts)).find(p => p.key === guard.key)?.exists).toBe(true);
  codes.set(guard.address, '0x1234');
  await expect(inspectContracts(client, artifacts)).rejects.toThrow('runtime');
  codes.delete(SENDER_CREATOR_V07);
  await expect(inspectContracts(client, artifacts)).rejects.toThrow('infrastructure');
});

it('checks an existing identity and takes the vault counter and epoch from the account', async () => {
  const id = '0x' + '12'.repeat(32);
  const state = { validator: V2_CONTRACTS.sphincsC7Validator, guardian: zeroAddress, paused: false,
    idCom: id, zkNonce: 9007199254740993n, authEpoch: 4n };
  const client = { getCode: async () => toHex(accountRuntime()), readContract: async ({ functionName }) => state[functionName] };
  await expect(demoState({ getCode: async () => undefined }, zeroAddress, id))
    .resolves.toEqual({ deployed: false, zkNonce: 0n, authEpoch: 0n });
  await expect(demoState(client, zeroAddress, id)).resolves.toMatchObject({ deployed: true, zkNonce: state.zkNonce, authEpoch: 4n });
  await expect(demoState(client, zeroAddress, '0x')).rejects.toThrow('identity');
  state.zkNonce = 1n << 64n;
  await expect(demoState(client, zeroAddress, id)).rejects.toThrow('counter');
  state.paused = true;
  await expect(demoState(client, zeroAddress, id)).rejects.toThrow('identity');
});
