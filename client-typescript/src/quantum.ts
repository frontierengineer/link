// The primitives and keys of section 13 (13.1, 13.2): ML-KEM-768 and ML-DSA-65, from
// @noble/post-quantum, and what each seed yields besides its classical keys. No connection
// uses them yet, and index.ts exports none of this.
//
// Whatever draws on randomness (an ephemeral ML-KEM key pair, an encapsulation, a hedged
// signature) goes through a QuantumSource, so that vectors can fix it.

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { b64u, concat, EMPTY, utf8 } from './bytes.js';
import { hkdf, sha256 } from './crypto.js';
import { parseJson } from './json.js';
import { identityFromSeed, networkKeyFromSeed, type Identity, type NetworkKey } from './identity.js';

export const KEM_PUBLIC_BYTES = 1184;
export const KEM_CIPHERTEXT_BYTES = 1088;
export const KEM_SECRET_BYTES = 32;
export const MLDSA_PUBLIC_BYTES = 1952;
export const MLDSA_SIGNATURE_BYTES = 3309;
export const PQ_DIGEST_BYTES = 32;

/** The context string of each ML-DSA signature (section 13). */
export const SIGN_CONTEXT = {
  roster: 'frontier-link/2/roster',
  register: 'frontier-link/2/register',
  sessionInit: 'frontier-link/2/session-init',
  sessionResp: 'frontier-link/2/session-resp',
  enrol: 'frontier-link/2/enrol',
} as const;

const KEY_LABEL = utf8('frontier-link/2/pq-key');

/** An ML-KEM-768 key pair made for one handshake. */
export class EphemeralKem {
  private dk: Uint8Array | undefined;

  constructor(
    /** The encapsulation key, 1184 bytes. */
    readonly ek: Uint8Array,
    dk: Uint8Array,
  ) {
    this.dk = dk;
  }

  /**
   * The secret `ct` holds, once: the key is erased whatever the outcome. A ciphertext of a wrong
   * length throws; any other wrong one yields a wrong secret (implicit rejection), never an error.
   */
  decapsulate(ct: Uint8Array): Uint8Array {
    const dk = this.dk;
    if (!dk) throw new Error('ml-kem: this key was used already');
    try {
      if (ct.length !== KEM_CIPHERTEXT_BYTES) throw new Error(`ml-kem: ciphertext must be ${KEM_CIPHERTEXT_BYTES} bytes`);
      return ml_kem768.decapsulate(ct, dk);
    } finally {
      this.erase();
    }
  }

  /** Erases the decapsulation key; for a handshake that ends before it is used. */
  erase(): void {
    this.dk?.fill(0);
    this.dk = undefined;
  }
}

/** An ML-DSA-65 key pair, from its 32-byte seed (FIPS 204 Algorithm 6). */
export interface MldsaKey {
  readonly publicKey: Uint8Array;
  readonly secretKey: Uint8Array;
}

/** Where key pairs, encapsulations and signatures come from: random ones, or a vector's. */
export interface QuantumSource {
  kemKeyPair(): EphemeralKem;
  /** Encapsulates to `ek`. Throws when `ek` is not an encapsulation key (FIPS 203 section 7.2). */
  encapsulate(ek: Uint8Array): { ct: Uint8Array; secret: Uint8Array };
  sign(key: MldsaKey, message: Uint8Array, context: string): Uint8Array;
}

/** Fresh randomness for every call, and hedged signatures. */
export const randomSource: QuantumSource = {
  kemKeyPair() {
    const { publicKey, secretKey } = ml_kem768.keygen();
    return new EphemeralKem(publicKey, secretKey);
  },
  encapsulate(ek) {
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(ek);
    return { ct: cipherText, secret: sharedSecret };
  },
  sign(key, message, context) {
    return ml_dsa65.sign(message, key.secretKey, { context: utf8(context) });
  },
};

export function mldsaKeyFromSeed(seed: Uint8Array): MldsaKey {
  if (seed.length !== 32) throw new TypeError('ml-dsa seed must be 32 bytes');
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return Object.freeze({ publicKey, secretKey });
}

/** Verifies an ML-DSA-65 signature. A key or a signature of another length is refused first. */
export function mldsaVerify(sig: Uint8Array, message: Uint8Array, publicKey: Uint8Array, context: string): boolean {
  if (publicKey.length !== MLDSA_PUBLIC_BYTES || sig.length !== MLDSA_SIGNATURE_BYTES) return false;
  try {
    return ml_dsa65.verify(sig, message, publicKey, { context: utf8(context) });
  } catch {
    return false;
  }
}

/** The pq digest of an ML-DSA public key (13.2): what a roster entry lists. */
export function pqDigest(publicKey: Uint8Array): Uint8Array {
  if (publicKey.length !== MLDSA_PUBLIC_BYTES) throw new TypeError(`ml-dsa public key must be ${MLDSA_PUBLIC_BYTES} bytes`);
  return sha256(concat(KEY_LABEL, publicKey));
}

/** The suite byte of section 13's handshake and pairing messages. */
export const SUITE = 0x02;

/** The pre-shared key of 13.4 and 13.7: `secret` is what `ct` holds for `ek`, `extra` what else goes in. */
export function hybridPsk(label: string, secret: Uint8Array, ek: Uint8Array, ct: Uint8Array, extra: Uint8Array = EMPTY): Uint8Array {
  const ikm = concat(secret, extra);
  try {
    return hkdf(ikm, EMPTY, concat(utf8(label), sha256(concat(ek, ct))), 32);
  } finally {
    ikm.fill(0);
  }
}

const strictUtf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

/** The JSON a message carries. Throws when it is not UTF-8 (a byte order mark is not JSON either) or not JSON. */
export function jsonOf(bytes: Uint8Array): unknown {
  return parseJson(strictUtf8.decode(bytes));
}

/** A node's identity with the ML-DSA key its seed also yields. */
export interface QuantumIdentity {
  readonly identity: Identity;
  readonly mldsa: MldsaKey;
  /** The pq digest of `mldsa.publicKey`, b64u, as the node's roster entry lists it. */
  readonly pq: string;
}

/** The seed ξ of a node's ML-DSA key. */
export function nodeMldsaSeed(seed: Uint8Array): Uint8Array {
  return hkdf(seed, EMPTY, utf8('frontier-link/2/ml-dsa-65'), 32);
}

/** The seed ξ of a network's ML-DSA key. */
export function networkMldsaSeed(networkSeed: Uint8Array): Uint8Array {
  return hkdf(networkSeed, EMPTY, utf8('frontier-link/2/network-ml-dsa-65'), 32);
}

export function quantumIdentity(seed: Uint8Array): QuantumIdentity {
  const identity = identityFromSeed(seed);
  const mldsa = mldsaKeyFromSeed(nodeMldsaSeed(seed));
  return Object.freeze({ identity, mldsa, pq: b64u(pqDigest(mldsa.publicKey)) });
}

/** A network's two keys, both from its network seed. */
export interface QuantumNetworkKey {
  readonly key: NetworkKey;
  readonly mldsa: MldsaKey;
  /** `mldsa.publicKey`, b64u: a moved roster's `networkKeyPq`. */
  readonly networkKeyPq: string;
}

export function quantumNetworkKey(networkSeed: Uint8Array): QuantumNetworkKey {
  const key = networkKeyFromSeed(networkSeed);
  const mldsa = mldsaKeyFromSeed(networkMldsaSeed(networkSeed));
  return Object.freeze({ key, mldsa, networkKeyPq: b64u(mldsa.publicKey) });
}
