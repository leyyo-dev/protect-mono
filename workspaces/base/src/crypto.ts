import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  hkdfSync,
  randomBytes,
  timingSafeEqual,
} from 'node:crypto';

/** The version byte of a payload of this format. */
const PAYLOAD_VERSION = 1;
/** Bytes of the header: version (1), key id (4), key modifier (16), nonce (12). */
const HEADER = 33;
const MODIFIER = 16;
const NONCE = 12;
const TAG = 16;
/** Bytes of a data key and of every derived key: AES-256. */
const KEY_BYTES = 32;
/** The flag of a payload with an end, in the first byte of its plaintext. */
const HAS_EXPIRY = 1;
/**
 * The version byte of a signature; its high bit keeps it apart from a payload's version, so one
 * is never read as the other.
 */
const SIGNATURE_VERSION = 0x81;
/** Bytes of the header of a signature without an end: version (1), key id (4), flags (1). */
const SIGNATURE_HEADER = 6;
/** Bytes of an HMAC-SHA256. */
const MAC = 32;
/**
 * The version byte of a blind index; like a signature's, its high bit keeps it apart from a
 * payload's version.
 */
const BLIND_VERSION = 0x82;

/** A signature taken apart, before its MAC is checked. */
interface SignatureParts {
  readonly keyId: number;
  /** The end of the signature, in milliseconds since the epoch; none for one without an end. */
  readonly expiresAt?: number;
  /** The authenticated header: version, key id, flags and the end. */
  readonly header: Buffer;
  readonly mac: Buffer;
}

/** A payload taken apart; `undefined` fields only when it could not be read. */
interface OpenedPayload {
  readonly keyId: number;
  /** The end of the payload, in milliseconds since the epoch; none for a payload without one. */
  readonly expiresAt?: number;
  readonly data: Buffer;
}
/**
 * The cryptography of the package: AES-256-GCM with a random 96-bit nonce, and a key per message
 * derived with HKDF-SHA256 from the data key, the purposes and a random 128-bit key modifier.
 *
 * A payload (version 1) is, in bytes:
 * `version (1) | key id (4, big-endian) | key modifier (16) | nonce (12) | ciphertext | tag (16)`;
 * the 33 bytes of the header are the additional authenticated data, so the version and the key
 * id cannot be changed either. The plaintext is `flags (1) | [end (8, ms, big-endian)] | data`, so
 * the end of a payload is encrypted and authenticated with it.
 *
 * The message key is `HKDF-SHA256(ikm = data key, salt = key modifier, info = purposes)`, the
 * purposes written as `leyyo.protect.v1` and every purpose with its length, so `a.b` + `c` never
 * equals `a` + `b.c`. A key per message keeps every key far below the 2^32 messages that NIST
 * allows for random nonces under one key, however busy the application is.
 * @see NIST SP 800-38D 8.3
 * @see RFC 5869
 * @internal
 */
export interface ProtectCrypto {
  /** Encrypts `data` for the purposes with the data key `key` of the id `keyId`. */
  seal(
    key: Uint8Array,
    keyId: number,
    purposes: readonly string[],
    data: Uint8Array,
    expiresAt?: number,
  ): Buffer;
  /** The key id of a payload; `undefined` when it is not a payload of this format. */
  keyIdOf(payload: Uint8Array): number | undefined;
  /** Decrypts a payload; `undefined` when it is not authentic for this key and these purposes. */
  open(
    key: Uint8Array,
    purposes: readonly string[],
    payload: Uint8Array,
  ): OpenedPayload | undefined;
  /**
   * Wraps a data key with a master key (AES-256-GCM); the additional data binds it to the id and
   * the times of its key, so a wrapped key cannot be moved to another record of the store.
   */
  wrap(master: Buffer, key: Uint8Array, binding: string): string;
  /** Unwraps a data key; `undefined` when the master key or the binding does not fit. */
  unwrap(master: Buffer, wrapped: string, binding: string): Buffer | undefined;
  /**
   * The id of a master key: 8 bytes of HKDF-SHA256 of it, in base64url. It names the master key
   * that wrapped a stored key without revealing anything of the master key.
   */
  masterIdOf(master: Buffer): string;
  /**
   * Signs `data` for the purposes with the data key `key` of the id `keyId`: HMAC-SHA256 under a
   * key derived with HKDF-SHA256 from the data key and the purposes (info `leyyo.protect.v1.mac`
   * and every purpose with its length; no salt, so the same key and purposes give the same MAC
   * key). A signature (version 1) is, in bytes:
   * `version (1, 0x81) | key id (4, big-endian) | flags (1) | [end (8, ms, big-endian)] | mac (32)`;
   * the MAC covers the header and the data, so neither the key id nor the end can be changed.
   * @see RFC 2104
   * @see RFC 5869
   */
  sign(
    key: Uint8Array,
    keyId: number,
    purposes: readonly string[],
    data: Uint8Array,
    expiresAt?: number,
  ): Buffer;
  /** A signature taken apart; `undefined` when it is not a signature of this format. */
  signatureOf(signature: Uint8Array): SignatureParts | undefined;
  /** Whether the MAC of a signature taken apart holds for `data`, compared in constant time. */
  isAuthentic(
    key: Uint8Array,
    purposes: readonly string[],
    parts: SignatureParts,
    data: Uint8Array,
  ): boolean;
  /**
   * A blind index of `data` for the purposes under the data key `key` of the id `keyId`: an
   * HMAC-SHA256 of the data under a key derived with HKDF-SHA256 from the data key and the
   * purposes (info `leyyo.protect.v1.blind` and every purpose with its length; no salt), so the
   * same data, key and purposes always give the same index, and the index of a signature's MAC key
   * is never the same. In bytes: `version (1, 0x82) | key id (4, big-endian) | mac (32)`.
   * @see RFC 2104
   * @see RFC 5869
   */
  blind(key: Uint8Array, keyId: number, purposes: readonly string[], data: Uint8Array): Buffer;
  /** A new random data key. */
  newKey(): Buffer;
}

class ProtectCryptoImpl implements ProtectCrypto {
  seal(
    key: Uint8Array,
    keyId: number,
    purposes: readonly string[],
    data: Uint8Array,
    expiresAt?: number,
  ): Buffer {
    const header = Buffer.alloc(HEADER);
    header.writeUInt8(PAYLOAD_VERSION, 0);
    header.writeUInt32BE(keyId, 1);
    randomBytes(MODIFIER).copy(header, 5);
    randomBytes(NONCE).copy(header, 5 + MODIFIER);
    const cipher = createCipheriv(
      'aes-256-gcm',
      this._messageKey(key, header.subarray(5, 5 + MODIFIER), purposes),
      header.subarray(5 + MODIFIER, HEADER),
    );
    cipher.setAAD(header);
    const prefix = Buffer.alloc(expiresAt === undefined ? 1 : 9);
    if (expiresAt !== undefined) {
      prefix.writeUInt8(HAS_EXPIRY, 0);
      prefix.writeBigUInt64BE(BigInt(expiresAt), 1);
    }
    const body = Buffer.concat([cipher.update(prefix), cipher.update(data), cipher.final()]);
    return Buffer.concat([header, body, cipher.getAuthTag()]);
  }

  keyIdOf(payload: Uint8Array): number | undefined {
    if (payload.length < HEADER + 1 + TAG || payload[0] !== PAYLOAD_VERSION) {
      return undefined;
    }
    return Buffer.from(payload.buffer, payload.byteOffset, payload.length).readUInt32BE(1);
  }

  open(
    key: Uint8Array,
    purposes: readonly string[],
    payload: Uint8Array,
  ): OpenedPayload | undefined {
    const bytes = Buffer.from(payload.buffer, payload.byteOffset, payload.length);
    const keyId = this.keyIdOf(bytes);
    if (keyId === undefined) {
      return undefined;
    }
    const header = bytes.subarray(0, HEADER);
    try {
      const decipher = createDecipheriv(
        'aes-256-gcm',
        this._messageKey(key, header.subarray(5, 5 + MODIFIER), purposes),
        header.subarray(5 + MODIFIER, HEADER),
      );
      decipher.setAAD(header);
      decipher.setAuthTag(bytes.subarray(bytes.length - TAG));
      const plain = Buffer.concat([
        decipher.update(bytes.subarray(HEADER, bytes.length - TAG)),
        decipher.final(),
      ]);
      const flags = plain.readUInt8(0);
      if (flags === 0) {
        return { keyId, data: plain.subarray(1) };
      }
      if (flags !== HAS_EXPIRY || plain.length < 9) {
        return undefined;
      }
      return { keyId, expiresAt: Number(plain.readBigUInt64BE(1)), data: plain.subarray(9) };
    } catch {
      // The tag did not match: changed, another purpose or another key.
      return undefined;
    }
  }

  wrap(master: Buffer, key: Uint8Array, binding: string): string {
    const nonce = randomBytes(NONCE);
    const cipher = createCipheriv('aes-256-gcm', master, nonce);
    cipher.setAAD(Buffer.from(binding, 'utf8'));
    const body = Buffer.concat([cipher.update(key), cipher.final()]);
    return Buffer.concat([nonce, body, cipher.getAuthTag()]).toString('base64url');
  }

  unwrap(master: Buffer, wrapped: string, binding: string): Buffer | undefined {
    const bytes = Buffer.from(wrapped, 'base64url');
    if (bytes.length !== NONCE + KEY_BYTES + TAG) {
      return undefined;
    }
    try {
      const decipher = createDecipheriv('aes-256-gcm', master, bytes.subarray(0, NONCE));
      decipher.setAAD(Buffer.from(binding, 'utf8'));
      decipher.setAuthTag(bytes.subarray(NONCE + KEY_BYTES));
      return Buffer.concat([
        decipher.update(bytes.subarray(NONCE, NONCE + KEY_BYTES)),
        decipher.final(),
      ]);
    } catch {
      return undefined;
    }
  }

  masterIdOf(master: Buffer): string {
    return Buffer.from(
      hkdfSync('sha256', master, Buffer.alloc(0), 'leyyo.protect.v1.master-id', 8),
    ).toString('base64url');
  }

  sign(
    key: Uint8Array,
    keyId: number,
    purposes: readonly string[],
    data: Uint8Array,
    expiresAt?: number,
  ): Buffer {
    const header = Buffer.alloc(SIGNATURE_HEADER + (expiresAt === undefined ? 0 : 8));
    header.writeUInt8(SIGNATURE_VERSION, 0);
    header.writeUInt32BE(keyId, 1);
    if (expiresAt !== undefined) {
      header.writeUInt8(HAS_EXPIRY, 5);
      header.writeBigUInt64BE(BigInt(expiresAt), SIGNATURE_HEADER);
    }
    return Buffer.concat([header, this._mac(key, purposes, header, data)]);
  }

  signatureOf(signature: Uint8Array): SignatureParts | undefined {
    const bytes = Buffer.from(signature.buffer, signature.byteOffset, signature.length);
    if (bytes.length < SIGNATURE_HEADER + MAC || bytes[0] !== SIGNATURE_VERSION) {
      return undefined;
    }
    const flags = bytes.readUInt8(5);
    const size = SIGNATURE_HEADER + (flags === HAS_EXPIRY ? 8 : 0);
    if ((flags !== 0 && flags !== HAS_EXPIRY) || bytes.length !== size + MAC) {
      return undefined;
    }
    const keyId = bytes.readUInt32BE(1);
    const header = bytes.subarray(0, size);
    const mac = bytes.subarray(size);
    return flags === HAS_EXPIRY
      ? { keyId, expiresAt: Number(bytes.readBigUInt64BE(SIGNATURE_HEADER)), header, mac }
      : { keyId, header, mac };
  }

  isAuthentic(
    key: Uint8Array,
    purposes: readonly string[],
    parts: SignatureParts,
    data: Uint8Array,
  ): boolean {
    return timingSafeEqual(this._mac(key, purposes, parts.header, data), parts.mac);
  }

  blind(key: Uint8Array, keyId: number, purposes: readonly string[], data: Uint8Array): Buffer {
    const header = Buffer.alloc(5);
    header.writeUInt8(BLIND_VERSION, 0);
    header.writeUInt32BE(keyId, 1);
    const blindKey = Buffer.from(
      hkdfSync('sha256', key, Buffer.alloc(0), this._info('leyyo.protect.v1.blind', purposes), MAC),
    );
    return Buffer.concat([header, createHmac('sha256', blindKey).update(data).digest()]);
  }

  newKey(): Buffer {
    return randomBytes(KEY_BYTES);
  }

  private _messageKey(key: Uint8Array, modifier: Buffer, purposes: readonly string[]): Buffer {
    return Buffer.from(
      hkdfSync('sha256', key, modifier, this._info('leyyo.protect.v1', purposes), KEY_BYTES),
    );
  }

  /** The HMAC-SHA256 of the header and the data, under the MAC key of the purposes. */
  private _mac(
    key: Uint8Array,
    purposes: readonly string[],
    header: Buffer,
    data: Uint8Array,
  ): Buffer {
    const macKey = Buffer.from(
      hkdfSync('sha256', key, Buffer.alloc(0), this._info('leyyo.protect.v1.mac', purposes), MAC),
    );
    return createHmac('sha256', macKey).update(header).update(data).digest();
  }

  /**
   * The HKDF info of a use and its purposes: the use, then every purpose as a 4-byte length and
   * its UTF-8 bytes. A purpose's length starts with a zero byte (at most 1024 bytes), so the info
   * of `leyyo.protect.v1` never equals that of `leyyo.protect.v1.mac`.
   */
  private _info(use: string, purposes: readonly string[]): Buffer {
    const parts: Buffer[] = [Buffer.from(use, 'utf8')];
    for (const purpose of purposes) {
      const text = Buffer.from(purpose, 'utf8');
      const length = Buffer.alloc(4);
      length.writeUInt32BE(text.length, 0);
      parts.push(length, text);
    }
    return Buffer.concat(parts);
  }
}

/**
 * The cryptography of the package.
 * @internal
 */
export const protectCrypto: ProtectCrypto = new ProtectCryptoImpl();
