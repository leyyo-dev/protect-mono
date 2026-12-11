import { Config, Field } from '@leyyo/core';
import { FQN } from '../namespace.ts';

/**
 * The exception that lets a memory key store run outside `development` and `test`
 * (`PROTECT_MEMORY_*`).
 */
@Config(FQN.of('ProtectMemoryConfig'), { prefix: 'PROTECT_MEMORY', onDemand: true })
export class ProtectMemoryConfig {
  /**
   * `PROTECT_MEMORY_REASON`: why a memory key store is fine in this environment (a demo, a preview
   * deploy). Its keys are gone when the pod ends, and every payload protected with them (cookies,
   * encrypted fields, signed links) can no longer be read; every pod has keys of its own. Without
   * a reason the key ring refuses to load outside `development` and `test`.
   */
  @Field('string | undefined')
  reason?: string;
}
