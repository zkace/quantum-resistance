// Public demos only: never accept an arbitrary chain or remote RPC endpoint.
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { concat, createPublicClient, createWalletClient, encodeDeployData, encodeFunctionData,
  encodePacked, formatEther, getCreate2Address, http, keccak256, padHex, parseEventLogs,
  toHex, zeroAddress } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';
import { entryPoint07Abi } from 'viem/account-abstraction';
import { arbitrumSepolia, baseSepolia, optimismSepolia, sepolia } from 'viem/chains';
import init, { SphincsSession } from '../public/wasm/sphincs/zk_ace_sphincs_wasm.js';
import { ENTRY_POINT_V07 as ep, CREATE2_DEPLOYER as proxy, EXPECTED_CODE_HASHES as hashes,
  V2_CONTRACTS as targets } from './verify-deployments-readonly.mjs';

const networks = new Map([
  ['arbitrum', [arbitrumSepolia, 'https://sepolia-rollup.arbitrum.io/rpc']],
  ['base', [baseSepolia, 'https://sepolia.base.org']],
  ['optimism', [optimismSepolia, 'https://sepolia.optimism.io']],
  ['ethereum', [sepolia, 'https://ethereum-sepolia-rpc.publicnode.com']],
]);
const artifact = name => JSON.parse(readFileSync(new URL('../../contracts/out/'+name+'.sol/'+name+'.json', import.meta.url)));
const packed = (a,b) => concat([padHex(toHex(a),{size:16}),padHex(toHex(b),{size:16})]);
const entry = { address:ep, abi:entryPoint07Abi };

async function run() {
  const [mode, network, address, ...extra] = process.argv.slice(2);
  if (!networks.has(network) || !['check','deploy','demo','rehearse'].includes(mode) ||
      extra.length || (address && (mode !== 'check' || !/^0x[\da-f]{40}$/i.test(address))))
    throw Error('Usage: testnet-demo.mjs check|deploy|demo|rehearse arbitrum|base|optimism|ethereum [public address for check]');
  const [chain,rpc] = networks.get(network);
  const local = mode === 'rehearse';
  const transport = http(local ? 'http://127.0.0.1:18545' : rpc,{timeout:20000,retryCount:2});
  const client = createPublicClient({chain,transport});
  const assertChain = async () => {
    if (!chain.testnet || await client.getChainId() !== chain.id) throw Error('RPC chain ID mismatch');
  };
  await assertChain();
  if(local && !/anvil/i.test(await client.request({method:'web3_clientVersion'}))) throw Error('Rehearsal requires local Anvil');
  const code = async (addr,want) => {
    const runtime = await client.getCode({address:addr});
    if (!runtime || runtime === '0x') return false;
    if(keccak256(runtime)!==want) throw Error('Unexpected runtime at '+addr);
    return true;
  };
  if (!await code(ep,hashes.entryPointV07) || !await code(proxy,hashes.create2Deployer))
    throw Error('Canonical EntryPoint v0.7 or CREATE2 proxy is absent');
  const jobs = [
    ['sphincsC7Validator','SphincsC7Validator',[]], ['starkVerifierV2','StarkVerifierV2',[]],
    ['pqMultisigValidator','PqMultisigValidator',[targets.sphincsC7Validator,3704n]],
    ['factoryV2','ZkAceAccountFactoryV2',[ep,targets.sphincsC7Validator]],
  ];
  const plans = [];
  for (const [id,name,args] of jobs) {
    const art=artifact(name), salt=keccak256(toHex('ZK-ACE:v2:'+name));
    const initCode=encodeDeployData({abi:art.abi,bytecode:art.bytecode.object,args});
    if(getCreate2Address({from:proxy,salt,bytecode:initCode}).toLowerCase()!==targets[id].toLowerCase())
      throw Error('Build does not match pinned address for '+name);
    const exists=await code(targets[id],hashes[id]);
    plans.push({id,name,exists,data:concat([salt,initCode])});
  }
  console.log(chain.name,chain.id,local?'LOCAL FORK':'PUBLIC TESTNET',Object.fromEntries(plans.map(p=>[p.name,p.exists?'verified':'missing'])));
  if(address) console.log('Test ETH balance:',formatEther(await client.getBalance({address})));
  if(mode==='check') return;
  if(mode==='demo' && plans.some(p=>!p.exists)) throw Error('Run deploy first; this network is not live');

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
    if(!await code(targets[p.id],hashes[p.id])) throw Error('No verified code after deployment: '+p.name);
  }
  if(mode==='deploy') return;

  // Domain-separated local derivation makes the demo account reusable by the same
  // gas signer, without recording a mnemonic or using any shared test fixture.
  const message='ZK-ACE TESTNET DEMO SEED v1:'+chain.id+':'+targets.factoryV2;
  const signature=await account.signMessage({message});
  const seed=createHash('sha512').update(Buffer.from(signature.slice(2),'hex')).digest();
  await init({module_or_path:readFileSync(new URL('../public/wasm/sphincs/zk_ace_sphincs_wasm_bg.wasm',import.meta.url))});
  const session=new SphincsSession(seed);
  seed.fill(0);
  try {
    const factory={address:targets.factoryV2,abi:artifact('ZkAceAccountFactoryV2').abi};
    const args=[session.commitment(),0n];
    const sender=await client.readContract({...factory,functionName:'getDefaultAddress',args});
    const nonce=await client.readContract({...entry,functionName:'getNonce',args:[sender,0n]});
    const deployed=await client.getCode({address:sender});
    const initCode=deployed&&deployed!=='0x'?'0x':concat([factory.address,encodeFunctionData({...factory,functionName:'createDefaultAccount',args})]);
    const callData=encodeFunctionData({abi:artifact('ZkAceAccountV2').abi,functionName:'execute',args:[account.address,0n,'0x']});
    const fees=await client.estimateFeesPerGas();
    const verification=2400000n, call=200000n, pre=160000n;
    const op={sender,nonce,initCode,callData,accountGasLimits:packed(verification,call),preVerificationGas:pre,
      gasFees:packed(fees.maxPriorityFeePerGas,fees.maxFeePerGas),paymasterAndData:'0x',signature:'0x'};
    const hash=await client.readContract({...entry,functionName:'getUserOpHash',args:[op]});
    const scoped=keccak256(encodePacked(['string','address','address','uint64','bytes32'],['ZK-ACE:ACCOUNT-OP:v2',sender,zeroAddress,0n,hash]));
    op.signature=session.sign_user_op(BigInt(chain.id),nonce,scoped);
    const required=(verification+call+pre)*fees.maxFeePerGas;
    const deposit=await client.readContract({...entry,functionName:'balanceOf',args:[sender]});
    if(deposit<required) await send({to:ep,value:required-deposit,data:encodeFunctionData({...entry,functionName:'depositTo',args:[sender]})});
    const result=await send({to:ep,data:encodeFunctionData({...entry,functionName:'handleOps',args:[[op],account.address]})});
    const matches=parseEventLogs({abi:entryPoint07Abi,eventName:'UserOperationEvent',logs:result.logs.filter(l=>l.address.toLowerCase()===ep.toLowerCase())});
    if(!matches.some(l=>l.args.success && l.args.userOpHash===hash && l.args.sender.toLowerCase()===sender.toLowerCase() && l.args.nonce===nonce))
      throw Error('Missing successful EntryPoint receipt for this operation');
    console.log('PQ operation verified',JSON.stringify({chainId:chain.id,sender,userOpHash:hash,transaction:result.transactionHash,localFork:local}));
  } finally { session.free(); }
}
run().catch(e=>{console.error(e.shortMessage||e.message);process.exitCode=1;});
