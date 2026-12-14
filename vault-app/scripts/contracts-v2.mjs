// Public expectations shared by the offline check and operator tools.
export const ENTRY_POINT_V07 = '0x0000000071727De22E5E9d8BAf0edAc6f37da032';
export const CREATE2_DEPLOYER = '0x4e59b44847b379578588920ca78fbf26c0b4956c';

export const SENDER_CREATOR_V07 = '0xEFC2c1444eBCC4Db75e7613d20C6a62fF67A167C';
export const EXPECTED_SENDER_CREATOR_V07_HASH = '0x283c9d14378f5f4c4e24045b87d621d48443fa5b4af7dd7180a599b3756a7689';

export const V2_CONTRACTS = {
  sphincsC7Validator: '0x5509c61adFE7Fe3af7086a8cc3f62189650E1f09',
  starkVerifierV2: '0xC37987EF8ce4C1c76F65AF9E4Ee1bcDF7cC23a6B',
  pqMultisigValidator: '0xa56De45004c9b331D61ef9b467BB8703321c0488',
  zkAceSafeGuard: '0x16EAb710228C84051Bb1edA6d6E683DFC4A7794D',
  factoryV2: '0xb50fd0d82bACf10554884Cf83280457629a089C4',
};

export const EXPECTED_CODE_HASHES = {
  entryPointV07: '0x8db5ff695839d655407cc8490bb7a5d82337a86a6b39c3f0258aa6c3b582fc58',
  create2Deployer: '0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989',
  sphincsC7Validator: '0x0d6e4cc1666517f9c4d8debb13935e9ee2cf282a083884064bc8359d654b5b02',
  starkVerifierV2: '0x2692f292446cf246102f8ea7acaa6bcb3fe4fe849c8df65e096b4331e4d85c54',
  pqMultisigValidator: '0x2bf4f66edea320e5674a3352e3be1b3fcf8ab47e731a7f83f760e165153ebc10',
  zkAceSafeGuard: '0xe711bfec738d91203d2533dbbb8dc2ef97b1ead367c24f54fc743d60888f7bf0',
  factoryV2: '0xad70f27cc4b9c92efcee0ebcef4c81670010381678d2b167859972a7f264cffc',
};

// The operator's read-only check observes components. Only an independently
// approved client release could change the preview policy.
export function previewStatus(coreReady = false, c7 = false, stark = false, multisig = false) {
  return {
    mode: 'PREVIEW_ONLY_DEPOSITS_DISABLED',
    depositsAllowed: { 'sphincs-c7': false, 'stark-v2': false, 'pq-multisig': false, 'safe-guard': false },
    accountComponentsMatched: {
      'sphincs-c7': coreReady && c7,
      'stark-v2': coreReady && stark,
      'pq-multisig': coreReady && c7 && multisig,
    },
  };
}
