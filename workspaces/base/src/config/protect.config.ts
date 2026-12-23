import { Config, Field, Secret } from '@leyyo/core';
import { FQN } from '../namespace.ts';

/**
 * The master keys of data protection (`PROTECT_MASTER_KEYS`): they encrypt the data keys of the key
 * ring where they are stored (key wrapping), so a copy of the store alone reads nothing. Each is 32
 * random bytes in base64 (`openssl rand -base64 32`), separated by `;`, newest first: the first one
 * wraps the keys created from now on, every one unwraps. A master key is rotated by putting the new
 * one in front, calling `keyRing.rewrap()` once, and removing the old one after that. Built on its
 * first read (`onDemand`), so only an application that protects something is asked for it.
 */
@Config(FQN.of('ProtectConfig'), { prefix: 'PROTECT', onDemand: true })
export class ProtectConfig {
  /**
   * The master keys, base64 of 32 bytes each, newest first. Empty only when a master key provider
   * wraps the data keys instead (`masterKeys.use`, a key management service).
   */
  @Field('List<leyyo.core.PlainText>')
  @Secret()
  masterKeys: string[] = [];
  /**
   * `PROTECT_REVOKED_KEYS`: the ids of revoked keys, separated by `;` (`3;7`). A key listed here
   * is revoked whatever the key store says, so someone who may write the store cannot lift its
   * revocation by putting its old record back; the list lives where the master keys live, out of
   * that person's reach. Add an id after `keyRing.revoke(id)`; never remove one.
   */
  @Field('List<leyyo.core.Integer>')
  revokedKeys: number[] = [];
}
