import { DeveloperError, ErrorDef, ServiceUnavailableError } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** What a `MasterKeyUnavailableError` is about. */
export interface MasterKeyUse {
  /** The name of the provider (`MasterKeyProvider.name`). */
  readonly provider: string;
  /** The id of the wrapping key, as the stored keys name it. */
  readonly masterId: string;
  /** What was asked of the service. */
  readonly operation: 'wrap' | 'unwrap';
}

/**
 * A master key provider (`MasterKeyProvider`: a key management service) could not wrap or unwrap a
 * data key now: the service is unreachable, throttles, refuses the access, or its key is disabled.
 * The key ring never falls back to another key: its load fails and it keeps the keys it held, for
 * at most `ProtectSettings.unwrapCacheMs`. Its params name the provider, the wrapping key, the
 * operation and what the service said (`reason`, `serviceStatus`); never key material, and the error of
 * the service is not attached, since a request to wrap carries the data key. 503.
 */
@ErrorDef(FQN, {
  message: 'The master key {{masterId}} of {{provider}} cannot {{operation}} a data key now',
})
export class MasterKeyUnavailableError extends ServiceUnavailableError {
  /**
   * The error of a failed call of a service, for a provider to throw: of what the service threw
   * it keeps the name (`ThrottlingException`, `HttpClientNetworkError`) as `reason` and a status
   * or code as `serviceStatus`, nothing else. A `MasterKeyUnavailableError` and a
   * `DeveloperError` (a mistake in the setup, not a failure of the service) are given back as
   * they are.
   */
  static about(use: MasterKeyUse, thrown: unknown): MasterKeyUnavailableError | DeveloperError {
    if (thrown instanceof MasterKeyUnavailableError || thrown instanceof DeveloperError) {
      return thrown;
    }
    const error = (typeof thrown === 'object' && thrown !== null ? thrown : {}) as {
      readonly name?: unknown;
      readonly code?: unknown;
      readonly status?: unknown;
      readonly statusCode?: unknown;
      readonly $metadata?: { readonly httpStatusCode?: unknown };
    };
    const status = [
      error.$metadata?.httpStatusCode,
      error.statusCode,
      error.status,
      error.code,
    ].find((s) => typeof s === 'number' || (typeof s === 'string' && /^[\w.-]{1,64}$/.test(s)));
    return new MasterKeyUnavailableError({
      ...use,
      reason: typeof error.name === 'string' ? error.name : typeof thrown,
      ...(status === undefined ? {} : { serviceStatus: status }),
    });
  }
}
