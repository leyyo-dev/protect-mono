import { DeveloperError } from '@leyyo/core';
import { protectCrypto } from './crypto.ts';
import { ProtectedPayloadExpiredError } from './errors/protected-payload-expired.error.ts';
import { ProtectedPayloadInvalidError } from './errors/protected-payload-invalid.error.ts';
import { ProtectedTextMalformedError } from './errors/protected-text-malformed.error.ts';
import { ProtectionKeyNotFoundError } from './errors/protection-key-not-found.error.ts';
import { ProtectionKeyRevokedError } from './errors/protection-key-revoked.error.ts';
import { ProtectionKeyTamperedError } from './errors/protection-key-tampered.error.ts';
import { keyRing, ringAccess } from './key-ring.ts';

/** The longest purpose, in characters. */
const PURPOSE_MAX = 256;
/** A payload as text: base64url without padding. */
const PAYLOAD_TEXT = /^[A-Za-z0-9_-]+$/;

/** When a protected payload ends; give one of the two, or neither for a payload without an end. */
export interface ProtectOptions {
  /** The moment after which the payload is refused with `ProtectedPayloadExpiredError`. */
  readonly expiresAt?: Date | string;
  /** How long from now the payload is read, in milliseconds. */
  readonly ttlMs?: number;
}

/**
 * Protects and unprotects payloads of one purpose (`dataProtection.forPurpose('caller.cookie')`):
 * encrypted and authenticated with the key ring's keys, readable only through a protector of the
 * same purposes. A payload of another purpose, a changed one or a cut one fails.
 */
export interface Protector {
  /** The purposes, outermost first: `['caller.cookie']`, `['entity.x', 'tenant:t1']`. */
  readonly purposes: readonly string[];
  /**
   * A protector of a narrower purpose: its payloads are read only by a protector of the same
   * chain (`forPurpose('a').forPurpose('b')`), never by `forPurpose('a')` or `forPurpose('b')`.
   * @throws {DeveloperError} `leyyo.protect.invalid-purpose`.
   */
  forPurpose(purpose: string): Protector;
  /**
   * Protects a text: base64url (no padding), safe in a cookie, a URL or a header.
   * @throws {DeveloperError} `leyyo.protect.not-ready`, `leyyo.protect.invalid-expiry`;
   * {ProtectionKeyNotFoundError} when the ring has no key at all; {ProtectedTextMalformedError}
   * for a text with a lone surrogate, which would read back as U+FFFD.
   * @see RFC 4648 5
   */
  protect(value: string, options?: ProtectOptions): string;
  /**
   * The text of a payload made by `protect` of the same purposes.
   * @throws {ProtectedPayloadInvalidError}, {ProtectedPayloadExpiredError},
   * {ProtectionKeyNotFoundError}, {ProtectionKeyRevokedError}; {DeveloperError}
   * `leyyo.protect.not-ready`.
   */
  unprotect(payload: string): string;
  /**
   * Protects bytes.
   * @throws {DeveloperError} like `protect`.
   */
  protectBytes(value: Uint8Array, options?: ProtectOptions): Uint8Array;
  /**
   * The bytes of a payload made by `protectBytes` of the same purposes.
   * @throws {ProtectedPayloadInvalidError} like `unprotect`.
   */
  unprotectBytes(payload: Uint8Array): Uint8Array;
  /**
   * A signature of a text that stays readable (a link's path and query): an HMAC-SHA256 of the
   * text with a key derived from the default key of the ring and the purposes, with the key id
   * and the end (`ttlMs`, `expiresAt`) authenticated in it; base64url (no padding), 51 characters
   * without an end and 62 with one. Unlike `protect`, the text is not in the signature: the caller
   * sends both, and `verify` takes both.
   * @throws {DeveloperError}, {ProtectionKeyNotFoundError}, {ProtectedTextMalformedError} like
   * `protect`.
   * @see RFC 2104
   */
  sign(data: string, options?: ProtectOptions): string;
  /**
   * Checks a signature made by `sign` of the same purposes for `data`; returns nothing when it
   * holds.
   * @throws {ProtectedPayloadInvalidError} not a signature, changed, of another text or another
   * purpose, or a text with a lone surrogate (`sign` makes none for it); {ProtectedPayloadExpiredError} after its end; {ProtectionKeyNotFoundError} its key is
   * not in the ring (a reload starts in the background); {ProtectionKeyRevokedError} its key was
   * revoked; {DeveloperError} `leyyo.protect.not-ready`.
   */
  verify(data: string, signature: string): void;
  /**
   * A blind index of a text, to find a stored value that is kept protected (protect-45): an
   * HMAC-SHA256 of the text under a key derived from the default key of the ring and the purposes,
   * with the key id in front; base64url (no padding), 50 characters. Unlike `protect`, the same
   * text, key and purposes always give the same index, so a store can compare it (`eq`, `in`,
   * a unique index) without ever holding the text; it tells which records share a value, and
   * nothing more without the key. The text is not in it and cannot be read back. Normalize the
   * text first (trim, lower case) when equal values may be spelled apart.
   * @throws {DeveloperError}, {ProtectionKeyNotFoundError}, {ProtectedTextMalformedError} like
   * `protect`.
   * @see RFC 2104
   */
  blind(value: string): string;
  /**
   * The blind indexes of a text under every key of the ring that is not revoked, newest first:
   * what a query looks for (`in`), so a value indexed before a rotation is still found. A revoked
   * key's index is left out, as its payloads no longer open. Empty when the ring holds no key.
   * @throws {DeveloperError} `leyyo.protect.not-ready`; {ProtectedTextMalformedError} for a text
   * with a lone surrogate.
   */
  blindAll(value: string): readonly string[];
}

/** A protector of a chain of purposes. */
class ProtectorImpl implements Protector {
  readonly purposes: readonly string[];

  constructor(purposes: readonly string[]) {
    this.purposes = purposes;
  }

  forPurpose(purpose: string): Protector {
    return new ProtectorImpl([...this.purposes, protectorTool.checkPurpose(purpose)]);
  }

  protect(value: string, options?: ProtectOptions): string {
    this._checkText(value);
    return this._seal(Buffer.from(value, 'utf8'), options).toString('base64url');
  }

  unprotect(payload: string): string {
    const bytes = protectorTool.bytesOf(payload);
    if (bytes === undefined) {
      throw new ProtectedPayloadInvalidError({ purpose: this._label() });
    }
    return this._open(bytes).toString('utf8');
  }

  protectBytes(value: Uint8Array, options?: ProtectOptions): Uint8Array {
    return this._seal(value, options);
  }

  unprotectBytes(payload: Uint8Array): Uint8Array {
    return this._open(payload);
  }

  /** The payload of `value` as a Node.js buffer, which `protect` writes as base64url. */
  private _seal(value: Uint8Array, options: ProtectOptions = {}): Buffer {
    protectorTool.checkReady();
    const expiresAt = this._expiryOf(options);
    const key = ringAccess.current();
    if (key === undefined) {
      throw new ProtectionKeyNotFoundError({ purpose: this._label() });
    }
    return protectCrypto.seal(key.material, key.id, this.purposes, value, expiresAt);
  }

  /** The bytes of a payload as a Node.js buffer, which `unprotect` reads as UTF-8. */
  private _open(payload: Uint8Array): Buffer {
    protectorTool.checkReady();
    const purpose = this._label();
    const keyId = protectCrypto.keyIdOf(payload);
    if (keyId === undefined) {
      throw new ProtectedPayloadInvalidError({ purpose });
    }
    const key = ringAccess.find(keyId);
    if (key === undefined) {
      throw new ProtectionKeyNotFoundError({ purpose, keyId });
    }
    const opened = protectCrypto.open(key.material, this.purposes, payload);
    if (opened === undefined) {
      throw new ProtectedPayloadInvalidError({ purpose });
    }
    if (key.isRevoked) {
      throw key.isTampered
        ? new ProtectionKeyTamperedError({ purpose, keyId })
        : new ProtectionKeyRevokedError({ purpose, keyId });
    }
    if (opened.expiresAt !== undefined && opened.expiresAt <= Date.now()) {
      throw new ProtectedPayloadExpiredError({
        purpose,
        expiredAt: new Date(opened.expiresAt).toISOString(),
      });
    }
    return opened.data;
  }

  sign(data: string, options: ProtectOptions = {}): string {
    protectorTool.checkReady();
    this._checkText(data);
    const expiresAt = this._expiryOf(options);
    const key = ringAccess.current();
    if (key === undefined) {
      throw new ProtectionKeyNotFoundError({ purpose: this._label() });
    }
    return protectCrypto
      .sign(key.material, key.id, this.purposes, Buffer.from(data, 'utf8'), expiresAt)
      .toString('base64url');
  }

  verify(data: string, signature: string): void {
    protectorTool.checkReady();
    const purpose = this._label();
    // No signature is made of a text with a lone surrogate (`sign` refuses it), so none verifies.
    if (!data.isWellFormed()) {
      throw new ProtectedPayloadInvalidError({ purpose });
    }
    const bytes = protectorTool.bytesOf(signature);
    const parts = bytes === undefined ? undefined : protectCrypto.signatureOf(bytes);
    if (parts === undefined) {
      throw new ProtectedPayloadInvalidError({ purpose });
    }
    const key = ringAccess.find(parts.keyId);
    if (key === undefined) {
      throw new ProtectionKeyNotFoundError({ purpose, keyId: parts.keyId });
    }
    if (!protectCrypto.isAuthentic(key.material, this.purposes, parts, Buffer.from(data, 'utf8'))) {
      throw new ProtectedPayloadInvalidError({ purpose });
    }
    if (key.isRevoked) {
      throw key.isTampered
        ? new ProtectionKeyTamperedError({ purpose, keyId: parts.keyId })
        : new ProtectionKeyRevokedError({ purpose, keyId: parts.keyId });
    }
    if (parts.expiresAt !== undefined && parts.expiresAt <= Date.now()) {
      throw new ProtectedPayloadExpiredError({
        purpose,
        expiredAt: new Date(parts.expiresAt).toISOString(),
      });
    }
  }

  blind(value: string): string {
    protectorTool.checkReady();
    this._checkText(value);
    const key = ringAccess.current();
    if (key === undefined) {
      throw new ProtectionKeyNotFoundError({ purpose: this._label() });
    }
    return protectCrypto
      .blind(key.material, key.id, this.purposes, Buffer.from(value, 'utf8'))
      .toString('base64url');
  }

  blindAll(value: string): readonly string[] {
    protectorTool.checkReady();
    this._checkText(value);
    const data = Buffer.from(value, 'utf8');
    return ringAccess
      .readable()
      .map((k) => protectCrypto.blind(k.material, k.id, this.purposes, data).toString('base64url'));
  }

  /** Refuses a text UTF-8 cannot hold as it is (a lone surrogate would become U+FFFD). */
  private _checkText(text: string): void {
    if (!text.isWellFormed()) {
      throw new ProtectedTextMalformedError({ purpose: this._label() });
    }
  }

  /** The purposes as one text, for errors. */
  private _label(): string {
    return this.purposes.join(' > ');
  }

  /** The end of a payload in milliseconds, from `expiresAt` or `ttlMs`. */
  private _expiryOf(options: ProtectOptions): number | undefined {
    const { expiresAt, ttlMs } = options;
    if (expiresAt !== undefined && ttlMs !== undefined) {
      throw this._expiryError('both');
    }
    if (ttlMs !== undefined) {
      if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) {
        throw this._expiryError('ttlMs');
      }
      return Date.now() + ttlMs;
    }
    if (expiresAt !== undefined) {
      const time = new Date(expiresAt).getTime();
      if (Number.isNaN(time) || time < 0) {
        throw this._expiryError('expiresAt');
      }
      return time;
    }
    return undefined;
  }

  private _expiryError(field: string): DeveloperError {
    return new DeveloperError(
      'leyyo.protect.invalid-expiry',
      'A protected payload ends either at expiresAt (a valid date) or after ttlMs (a positive integer)',
      {
        purpose: this._label(),
        field,
        hint: 'The end of a payload is one moment; it is written into the payload and checked when it is read.',
        fix: 'Give one of them: protector.protect(value, { ttlMs: 900_000 }) or protector.protect(value, { expiresAt: new Date(...) }).',
      },
    );
  }
}
/**
 * Checks shared by the protectors.
 * @internal
 */
export interface ProtectorTool {
  /** A new protector of one purpose. */
  of(purpose: string): Protector;
  /**
   * A purpose: a non-empty, well-formed text (no lone surrogate) of at most 256 characters.
   * @throws {DeveloperError} `leyyo.protect.invalid-purpose`.
   */
  checkPurpose(purpose: string): string;
  /**
   * The ring is loaded.
   * @throws {DeveloperError} `leyyo.protect.not-ready`.
   */
  checkReady(): void;
  /**
   * The bytes of a payload or a signature given as text; `undefined` unless the text is the one
   * canonical base64url spelling of its bytes. `Buffer.from(text, 'base64url')` ignores the
   * unused low bits of the last character and a trailing lone character, so without this one
   * payload would open under up to 16 texts, and a record of used one-time tokens kept by their
   * text could be replayed with a changed last character.
   * @see RFC 4648 3.5
   */
  bytesOf(text: string): Buffer | undefined;
}

class ProtectorToolImpl implements ProtectorTool {
  of(purpose: string): Protector {
    return new ProtectorImpl([this.checkPurpose(purpose)]);
  }

  checkPurpose(purpose: string): string {
    if (
      typeof purpose !== 'string' ||
      purpose.trim() === '' ||
      purpose.length > PURPOSE_MAX ||
      !purpose.isWellFormed()
    ) {
      throw new DeveloperError(
        'leyyo.protect.invalid-purpose',
        'A purpose is a non-empty, well-formed text of at most 256 characters',
        {
          hint: 'The purpose names what a payload is for; a protector of another purpose cannot read it. A lone surrogate would be written as U+FFFD, so two purposes that differ only there would share their keys.',
          fix: "Name it after its use: dataProtection.forPurpose('velo.billing.invoice-link').",
        },
      );
    }
    return purpose;
  }

  bytesOf(text: string): Buffer | undefined {
    if (!PAYLOAD_TEXT.test(text)) {
      return undefined;
    }
    const bytes = Buffer.from(text, 'base64url');
    return bytes.toString('base64url') === text ? bytes : undefined;
  }

  checkReady(): void {
    if (!keyRing.isLoaded) {
      throw new DeveloperError(
        'leyyo.protect.not-ready',
        'Data protection is used before its key ring was loaded',
        {
          hint: 'The keys are loaded from the store at the bootstrap of the application (ProtectionHost); before it nothing can be protected.',
          fix: 'Protect in handlers and later lifecycle stages, or load the ring first: await keyRing.refresh().',
        },
      );
    }
  }
}

/**
 * Checks shared by the protectors.
 * @internal
 */
export const protectorTool: ProtectorTool = new ProtectorToolImpl();
