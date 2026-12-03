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
  /** The master keys, base64 of 32 bytes each, newest first. */
  @Field('List<leyyo.core.PlainText>')
  @Secret()
  masterKeys!: string[];
}
