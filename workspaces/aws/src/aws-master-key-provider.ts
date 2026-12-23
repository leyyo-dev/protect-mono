import { DeveloperError } from '@leyyo/core';
import { DecryptCommand, EncryptCommand, type KMSClient } from '@aws-sdk/client-kms';
import {
  MasterKeyUnavailableError,
  type MasterKeyProvider,
  type WrappedDataKey,
} from '@leyyo/protect';

/** Options of `new AwsMasterKeyProvider(...)`. */
export interface AwsMasterKeyProviderOptions {
  /** The client of the application, with its region and credentials (`new KMSClient()`). */
  readonly client: Pick<KMSClient, 'send'>;
  /**
   * The ARN of the symmetric KMS key that wraps (`arn:aws:kms:eu-west-1:111122223333:key/...`). An
   * alias is refused: every unwrap names its key, so a wrapping is never opened by another key
   * than the stored key says.
   */
  readonly key: string;
  /** The ARNs of keys that only unwrap, until `keyRing.rewrap()` moved every key to `key`. */
  readonly oldKeys?: readonly string[];
  /** The name of the provider, in front of its master ids; `aws-kms` by default. */
  readonly name?: string;
}

/** The ARN of a KMS key, a multi-Region key included; never an alias. */
const KEY_ARN = /^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key\/[A-Za-z0-9-]+$/;
/** The key of the encryption context that carries the binding. */
const CONTEXT_KEY = 'leyyo.protect.binding';
/** The errors of `Decrypt` that say: this wrapping does not open with this key and context. */
const NO_FIT: readonly string[] = ['InvalidCiphertextException', 'IncorrectKeyException'];

/**
 * AWS KMS as the master key provider of `@leyyo/protect` (`masterKeys.use(...)`): `Encrypt` wraps
 * a data key and `Decrypt` unwraps it, with the binding of the key as the encryption context
 * (`leyyo.protect.binding`), which KMS authenticates: a wrapping opens only with the context it
 * was made with. The master id is `aws-kms:<key ARN>`. KMS rotates a key behind its ARN and keeps
 * every older version for `Decrypt`, so a rotation in KMS needs no `keyRing.rewrap()`; the
 * context is written to CloudTrail in clear, and holds only the id and the times of a key.
 */
export class AwsMasterKeyProvider implements MasterKeyProvider {
  readonly name: string;
  readonly isRemote = true;
  private readonly _keys: readonly string[];

  /**
   * Checks the key ARNs.
   * @throws {DeveloperError} `leyyo.protect.aws.invalid-key` for an alias, a key id or another ARN.
   */
  constructor(private readonly _options: AwsMasterKeyProviderOptions) {
    this.name = _options.name ?? 'aws-kms';
    this._keys = [_options.key, ...(_options.oldKeys ?? [])];
    for (const key of this._keys) {
      if (!KEY_ARN.test(key)) {
        throw new DeveloperError(
          'leyyo.protect.aws.invalid-key',
          `The KMS key ${key} is not the ARN of a key`,
          {
            key,
            hint: 'An alias can be pointed at another key, and a bare key id leaves the account and region to the client; the stored keys name the key that wrapped them by its ARN.',
            fix: 'Give the key ARN: arn:aws:kms:<region>:<account>:key/<key id> (aws kms describe-key --key-id alias/<name> --query KeyMetadata.Arn).',
          },
        );
      }
    }
  }

  /** Whether the master id names one of the configured keys. */
  owns(masterId: string): boolean {
    return this._keys.some((k) => masterId === `${this.name}:${k}`);
  }

  /** `Encrypt` under the wrapping key, or under the key of `stayWith`. */
  async wrap(key: Uint8Array, binding: string, stayWith?: string): Promise<WrappedDataKey> {
    const arn =
      stayWith !== undefined && this.owns(stayWith) ? this._arnOf(stayWith) : this._options.key;
    const masterId = `${this.name}:${arn}`;
    try {
      const answer = await this._options.client.send(
        new EncryptCommand({
          KeyId: arn,
          Plaintext: key,
          EncryptionContext: { [CONTEXT_KEY]: binding },
        }),
      );
      if (answer.CiphertextBlob === undefined || answer.KeyId !== arn) {
        throw new MasterKeyUnavailableError({
          provider: this.name,
          masterId,
          operation: 'wrap',
          reason: 'unexpected-answer',
        });
      }
      return { masterId, wrapped: Buffer.from(answer.CiphertextBlob).toString('base64url') };
    } catch (e) {
      throw MasterKeyUnavailableError.about(
        { provider: this.name, masterId, operation: 'wrap' },
        e,
      );
    }
  }

  /** `Decrypt` with the key the master id names; `undefined` when KMS says it does not open. */
  async unwrap(wrapped: WrappedDataKey, binding: string): Promise<Buffer | undefined> {
    const use = { provider: this.name, masterId: wrapped.masterId, operation: 'unwrap' } as const;
    try {
      const answer = await this._options.client.send(
        new DecryptCommand({
          KeyId: this._arnOf(wrapped.masterId),
          CiphertextBlob: Buffer.from(wrapped.wrapped, 'base64url'),
          EncryptionContext: { [CONTEXT_KEY]: binding },
        }),
      );
      if (answer.Plaintext === undefined) {
        throw new MasterKeyUnavailableError({ ...use, reason: 'unexpected-answer' });
      }
      return Buffer.from(answer.Plaintext);
    } catch (e) {
      if (NO_FIT.includes((e as { readonly name?: unknown } | null)?.name as string)) {
        return undefined;
      }
      throw MasterKeyUnavailableError.about(use, e);
    }
  }

  private _arnOf(masterId: string): string {
    return masterId.slice(this.name.length + 1);
  }
}
