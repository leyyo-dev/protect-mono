import { Config, Field } from '@leyyo/core';
import { FQN } from '../namespace.ts';

/** Whether the table of the keys is made when the application starts (`PROTECT_SQL_SCHEMA_*`). */
@Config(FQN.of('ProtectSqlSchemaConfig'), { prefix: 'PROTECT_SQL_SCHEMA', onDemand: true })
export class ProtectSqlSchemaConfig {
  /**
   * `PROTECT_SQL_SCHEMA_ON_START`: makes the table of the keys at the start, for this package
   * alone; without it `SCHEMA_ON_START` of `@leyyo/core` decides for every package
   * (`schemaSteps.isOnStart`): on by default in `development` and `test`, off in `staging` and
   * `production`, where the deploy step `leyyo run core.schema` makes it (its step `protect`).
   */
  @Field('boolean | undefined')
  onStart?: boolean;
}
