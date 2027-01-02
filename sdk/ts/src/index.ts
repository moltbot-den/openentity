// Reference TypeScript SDK for the Open Entity Identity Standard (OEIS-1).
// Runs unchanged in Node 22.13+ and Cloudflare Workers: WebCrypto Ed25519 for signing,
// @noble for hashing, verification and secp256k1. No node: imports.
// This file is the public surface: only the names listed here are exported (test/api.test.ts pins them).
export { SPEC, DECLARATION_VERSION, DECLARATION_TEXT, DECLARATION_SHA256, canonicalize, parseJson, sha256, sha256Hex, base58btcEncode, base58btcDecode, randomNonce, nowSeconds, type KeyPair, keyPairFromJwk, generateKeyPair, keyPairFromSeed, didKeyFromPublicKey, publicKeyFromDidKey, verificationMethodId, normalizeEid, type Proof, type Resolver, hashData, signProof, signObject, verifyProof, verifyObject, eip712Digest, recoverEip712 } from "./core.ts";
export { buildDocument, buildDeclaration, successorDocument, buildRotation, recordEntryHash, validate, checkTimestamp, mintStamp, checkStamp, buildPresentation, verifyPresentation, ownDocument, ownRecordHead, endedText, type IdentityState, A2A_EXTENSION_URI, a2aExtension, agentCard, signAttestation, signRevocation, buildDidDocument, buildOpenEntityJson } from "./objects.ts";
export { rotate, CLIENTS, type Client, adopt, type TrustReport, clearTrustCache, didWebResolver, trust, identityState } from "./registry.ts";
export { leafHash, nodeHash, merkleRoot, inclusionProof, verifyInclusion, consistencyProof, verifyConsistency, logLeaf, checkpointBody, signNote, noteVkey, verifyNote } from "./merkle.ts";
export { DEFAULT_REGISTRY, DISPUTE_REASONS, type DisputeReason, withdraw, record, dispute, find, present } from "./client.ts";
export { OpenEntityError, HttpSigError, type RegistryErrorCode, type LocalErrorCode } from "./errors.ts";
export { httpSigBase, signRequest, verifyRequest, verifyResponse } from "./httpsig.ts";
export { approvalDigest, payloadDigest, verifyApproval, verifyQuorum, verifyKeyLog, type Credential, type KeyLogState, type KeyLogResult, type KeyLogOptions, type KeyLogError, type ApprovalOptions, type ApprovalResult, type ApprovalError, type QuorumOptions, type QuorumResult, type QuorumError } from "./owner.ts";
export { pairSas } from "./pair.ts";
export { pair, Owner, type Signer, type BearerCredential, type Paired, type InboxItem, type AgentState, type Listener } from "./agent.ts";
export { mandateDigest, verifyMandate, cartDigest, cartError, mandateCovers, receiptError, receiptEip712Digest, addReceiptEip712Proof, signReceipt, verifyReceipt, verifyReceiptChain, verifyAgentForCheckout, RAILS, type Mandate, type Cart, type CartLine, type Limits, type Scope, type MandateOptions, type MandateResult, type MandateError, type MandateStatus, type CoverReason, type Receipt, type Party, type ReceiptResult, type ReceiptError, type ChainError, type AgentPolicy, type AgentFacts, type CheckoutInput, type CheckoutDecision } from "./commerce.ts";
export { verifyWag, wagEntity, wagToken, wagExchange, type WagToken, type WagTokenOptions, type WagExchange, type WagOptions, type WagResult, type WagError, type WagClaims, type WagEntityResult } from "./wag.ts";
