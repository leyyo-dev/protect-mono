import { Field, Settings } from '@leyyo/core';
import { FQN } from './namespace.ts';

/**
 * How the key ring rotates and refreshes; the defaults are those of the ASP.NET Core Data
 * Protection API (a key lives 90 days, a new one is made 2 days before the default one expires and
 * becomes the default 2 days after it was made), changeable in the settings files:
 * `{ "leyyo.protect.ProtectSettings": { "keyLifetimeMs": 2592000000 } }`. The key ring checks them
 * together when it loads (`leyyo.protect.invalid-settings`).
 */
@Settings(FQN.of('ProtectSettings'))
export class ProtectSettings {
  /** How long a key protects new payloads, from its activation, in milliseconds; 90 days. */
  @Field('leyyo.core.Integer')
  keyLifetimeMs = 90 * 86_400_000;
  /**
   * How long before the default key expires a new key is made, in milliseconds; 2 days. At least
   * `activationDelayMs`, so the new key is active before the old one expires.
   */
  @Field('leyyo.core.Integer')
  renewBeforeMs = 2 * 86_400_000;
  /**
   * How long a new key waits before it protects new payloads, in milliseconds; 2 days. Every pod
   * reloads the ring in that time (`refreshMs`), so a payload made with the new key is never sent
   * to a pod that does not know it. The first key of a ring, and a key made when no key can
   * protect, is active at once.
   */
  @Field('leyyo.core.Integer')
  activationDelayMs = 2 * 86_400_000;
  /**
   * How often every pod reloads the ring from the store (new keys, revocations), in
   * milliseconds; one hour. Less than `activationDelayMs`.
   */
  @Field('leyyo.core.Integer')
  refreshMs = 3_600_000;
  /**
   * The shortest wait between two reloads started by a payload whose key the ring does not know
   * (a key another pod made a moment ago), in milliseconds; 10 seconds.
   */
  @Field('leyyo.core.Integer')
  unknownKeyRefreshMs = 10_000;
  /**
   * The keys the ring holds at most, the newest by id; older ones are left out with a warning and
   * their payloads fail with `ProtectionKeyNotFoundError`. 1000 keys of 90 days cover 250 years.
   */
  @Field('leyyo.core.Integer')
  maxKeys = 1000;
  /**
   * How long the ring uses a data key that a remote master key provider (a key management
   * service) unwrapped without asking it again, in milliseconds; one day. A load asks again after
   * half of it, so a service that is down for a while goes unnoticed; a key not confirmed within
   * the whole time is not used any more (`ProtectionKeyNotFoundError`), so an access withdrawn in
   * the service holds on every pod within a day. At least twice `refreshMs`. The master keys of
   * the configuration are local and are not cached.
   */
  @Field('leyyo.core.Integer')
  unwrapCacheMs = 86_400_000;
}
