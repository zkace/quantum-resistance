# v1 retirement and v2 status

Do not use or fund the legacy deployments on Arbitrum One, Base, or OP Mainnet.
The original prover did not adequately protect witness privacy and the original
verifier did not enforce all necessary validity conditions. The detailed
historical reproduction is not part of this public release.

v2 uses new contracts, canonical field encodings, explicit signature domains,
and a vault that checks deployed runtime bytecode before enabling transfers.
This is pre-audit software. Formal checks are not an independent security audit.
See [verification scope](formal-verification.md) and [audit scope](audit-scope.md).
