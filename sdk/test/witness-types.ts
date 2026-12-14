// Compile as a consumer of the generated declarations after the SDK build.
import type {
  ZkAceUserOpWitnessV2, ZkAceEip1271WitnessV2, ZkAceProver, ZkAceWitnessV2,
} from '../dist/index.js';

declare const prover: ZkAceProver;
declare const operation: ZkAceUserOpWitnessV2;
declare const message: ZkAceEip1271WitnessV2;
declare const unscoped: ZkAceWitnessV2;
declare const digest: `0x${string}`;

prover.authorizeUserOp(operation, digest);
prover.signEip1271(message, digest);
// @ts-expect-error direct UserOp authorization requires the vault address
prover.authorizeUserOp(unscoped, digest);
// @ts-expect-error direct message signing requires the vault address
prover.signEip1271(unscoped, digest);
