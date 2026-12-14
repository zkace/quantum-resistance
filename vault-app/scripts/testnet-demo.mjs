// Public demos only: never accept an arbitrary chain or remote RPC endpoint.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { createHash } from 'node:crypto';
import { concat, createPublicClient, createWalletClient, encodeFunctionData,
  encodePacked, formatEther, http, keccak256, padHex, toHex, zeroAddress } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { entryPoint07Abi } from 'viem/account-abstraction';
import { arbitrumSepolia, baseSepolia, optimismSepolia, sepolia } from 'viem/chains';
import init, { SphincsSession } from '../public/wasm/sphincs/zk_ace_sphincs_wasm.js';
import { ENTRY_POINT_V07 as ep, CREATE2_DEPLOYER as proxy, EXPECTED_CODE_HASHES as hashes,
  V2_CONTRACTS as targets, SENDER_CREATOR_V07, EXPECTED_SENDER_CREATOR_V07_HASH } from './contracts-v2.mjs';
import { verifiedArtifacts, readArtifact as artifact, accountRuntimeHash } from './artifacts-v2.mjs';
import { operationReceipt } from './operation-receipt.mjs';

const networks = new Map([
  ['arbitrum', [arbitrumSepolia, 'https://sepolia-rollup.arbitrum.io/rpc']],
  ['base', [baseSepolia, 'https://sepolia.base.org']],
  ['optimism', [optimismSepolia, 'https://sepolia.optimism.io']],
  ['ethereum', [sepolia, 'https://ethereum-sepolia-rpc.publicnode.com']],
]);
const packed = (a,b) => concat([padHex(toHex(a),{size:16}),padHex(toHex(b),{size:16})]);
const entry = { address:ep, abi:entryPoint07Abi };

const usage = 'Usage: testnet-demo.mjs offline | check|deploy|demo|rehearse arbitrum|base|optimism|ethereum [public address for check]';

export function parseDemoArgs(args) {
  const [mode, network, address] = args;
  if (args.length === 1 && ['offline', '--help'].includes(mode)) return { mode };
  if (!networks.has(network) || !['check','deploy','demo','rehearse'].includes(mode) ||
      (args.length !== 2 && !(args.length === 3 && mode === 'check' && /^0x[\da-f]{40}$/i.test(address)))) {
    throw Error(usage);
  }
  const [chain, rpc] = networks.get(network);
  return { mode, chain, rpc, address };
}

export async function checkNetwork(client, chain, local) {
  if (!chain.testnet || await client.getChainId() !== chain.id) throw Error('RPC chain ID mismatch');
  if (local && !/^anvil(?:[\/ -]|$)/i.test(await client.request({ method: 'web3_clientVersion' }))) {
    throw Error('Rehearsal requires local Anvil');
  }
}

async function matchesCode(client, address, expected) {
  const code = await client.getCode({ address });
  if (!code || code === '0x') return false;
  if (keccak256(code) !== expected) throw Error('Unexpected runtime at ' + address);
  return true;
}

export async function inspectContracts(client, artifacts) {
  for (const [address, expected] of [[ep, hashes.entryPointV07], [proxy, hashes.create2Deployer],
    [SENDER_CREATOR_V07, EXPECTED_SENDER_CREATOR_V07_HASH]]) {
    if (!await matchesCode(client, address, expected)) throw Error('Missing infrastructure at ' + address);
  }
  return Promise.all(artifacts.map(async (a) => ({
    ...a, exists: await matchesCode(client, a.address, a.hash), data: concat([a.salt, a.initCode]),
  })));
}

export async function demoState(client, sender, commitment) {
  const deployed = await matchesCode(client, sender, accountRuntimeHash());
  if (!deployed) return { deployed, zkNonce: 0n, authEpoch: 0n };
  const account = { address: sender, abi: artifact('ZkAceAccountV2').abi };
  const [validator, idCom, guardian, paused, zkNonce, authEpoch] = await Promise.all(
    ['validator','idCom','guardian','paused','zkNonce','authEpoch'].map(functionName =>
      client.readContract({ ...account, functionName })));
  if (validator.toLowerCase() !== targets.sphincsC7Validator.toLowerCase() ||
      idCom.toLowerCase() !== commitment.toLowerCase() || guardian !== zeroAddress || paused !== false) {
    throw Error('Demo account no longer has the active, unpaused default identity');
  }
  if (zkNonce < 0n || zkNonce >= 1n << 64n) throw Error('Demo counter outside signer range');
  return { deployed, zkNonce, authEpoch };
}

async function run() {
  const { mode, chain, rpc, address } = parseDemoArgs(process.argv.slice(2));
  if (mode === '--help') return console.log(usage);
  const artifacts = verifiedArtifacts();
  if (mode === 'offline') {
    console.log(JSON.stringify({ schema: 'zkace-testnet-plan/1', scope: 'offline', networkChecked: false,
      expected: artifacts.map(({ label, address, hash }) => ({ label, address, hash })) }, null, 2));
    return;
  }
  const local = mode === 'rehearse';
  const transport = http(local ? 'http://127.0.0.1:18545' : rpc,{timeout:20000,retryCount:2});
  const client = createPublicClient({chain,transport});
  const assertChain = () => checkNetwork(client, chain, local);
  await assertChain();
  const plans = await inspectContracts(client, artifacts);
  console.log(chain.name, chain.id, local ? 'LOCAL FORK' : 'PUBLIC TESTNET',
    Object.fromEntries(plans.map(p => [p.label, p.exists ? 'verified' : 'missing'])));
  if(address) console.log('Test ETH balance:',formatEther(await client.getBalance({address})));
  if (mode === 'check') {
    if (plans.some(p => !p.exists)) process.exitCode = 2;
    return;
  }
  if(mode==='demo' && plans.some(p=>!p.exists)) throw Error('Run deploy first; this network is not live');

  if (mode === 'deploy' && plans.every(p => p.exists)) return;
  if(!local && !process.env.ZKACE_TESTNET_KEY) throw Error('Use a dedicated testnet-only signer via ZKACE_TESTNET_KEY');
  const account=privateKeyToAccount(local?generatePrivateKey():process.env.ZKACE_TESTNET_KEY);
  const wallet=createWalletClient({chain,account,transport});
  if(local) await client.request({method:'anvil_setBalance',params:[account.address,toHex(10n**18n)]});
  if(await client.getBalance({address:account.address})===0n) throw Error('No test ETH for gas');
  async function send(tx) {
    await assertChain();
    const gas=await client.estimateGas({...tx,account:account.address});
    const fees=await client.estimateFeesPerGas();
    const limit=gas*13n/10n+1000n;
    if (limit*fees.maxFeePerGas+(tx.value||0n)>2n*10n**16n) throw Error('Per-transaction cap of 0.02 test ETH exceeded');
    const hash=await wallet.sendTransaction({...tx,gas:limit,...fees});
    const receipt=await client.waitForTransactionReceipt({hash});
    if(receipt.status!=='success') throw Error('Transaction failed: '+hash);
    console.log(local?'Fork transaction':chain.blockExplorers.default.url+'/tx/'+hash,local?hash:'');
    return receipt;
  }
  for(const p of plans.filter(p=>!p.exists)) {
    await send({to:proxy,data:p.data});
    if (!await matchesCode(client, p.address, p.hash)) throw Error('No verified code after deployment: ' + p.label);
  }
  if(mode==='deploy') return;

  // Domain-separated local derivation makes the demo account reusable by the same
  // gas signer, without recording a mnemonic or using any shared test fixture.
  const message='ZK-ACE TESTNET DEMO SEED v1:'+chain.id+':'+targets.factoryV2;
  const signature=await account.signMessage({message});
  await init({module_or_path:readFileSync(new URL('../public/wasm/sphincs/zk_ace_sphincs_wasm_bg.wasm',import.meta.url))});
  const seed = createHash('sha512').update(Buffer.from(signature.slice(2), 'hex')).digest();
  let session;
  try {
    session = new SphincsSession(seed);
  } finally {
    seed.fill(0);
  }
  try {
    const factory={address:targets.factoryV2,abi:artifact('ZkAceAccountFactoryV2').abi};
    const args=[session.commitment(),0n];
    const sender=await client.readContract({...factory,functionName:'getDefaultAddress',args});
    const nonce=await client.readContract({...entry,functionName:'getNonce',args:[sender,0n]});
    const { deployed, zkNonce, authEpoch } = await demoState(client, sender, args[0]);
    const initCode=deployed?'0x':concat([factory.address,encodeFunctionData({...factory,functionName:'createDefaultAccount',args})]);
    const callData=encodeFunctionData({abi:artifact('ZkAceAccountV2').abi,functionName:'execute',args:[account.address,0n,'0x']});
    const fees=await client.estimateFeesPerGas();
    const verification=2400000n, call=200000n, pre=160000n;
    const op={sender,nonce,initCode,callData,accountGasLimits:packed(verification,call),preVerificationGas:pre,
      gasFees:packed(fees.maxPriorityFeePerGas,fees.maxFeePerGas),paymasterAndData:'0x',signature:'0x'};
    const hash=await client.readContract({...entry,functionName:'getUserOpHash',args:[op]});
    const scoped=keccak256(encodePacked(['string','address','address','uint64','bytes32'],['ZK-ACE:ACCOUNT-OP:v2',sender,zeroAddress,authEpoch,hash]));
    op.signature=session.sign_user_op(BigInt(chain.id),zkNonce,scoped);
    const required=(verification+call+pre)*fees.maxFeePerGas;
    const deposit=await client.readContract({...entry,functionName:'balanceOf',args:[sender]});
    if(deposit<required) await send({to:ep,value:required-deposit,data:encodeFunctionData({...entry,functionName:'depositTo',args:[sender]})});
    const result=await send({to:ep,data:encodeFunctionData({...entry,functionName:'handleOps',args:[[op],account.address]})});
    if (!operationReceipt(result, hash, sender, nonce)?.success)
      throw Error('Missing successful EntryPoint receipt for this operation');
    console.log('PQ operation verified',JSON.stringify({chainId:chain.id,sender,userOpHash:hash,transaction:result.transactionHash,localFork:local}));
  } finally { session.free(); }
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  run().catch(e => { console.error(e.shortMessage || e.message); process.exitCode = 1; });
}
