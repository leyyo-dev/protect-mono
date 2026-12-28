import { BaseError, ErrorDef } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/**
 * A text to protect or sign that is not well-formed: it holds a lone surrogate (`'\uD800'`).
 * UTF-8 has no bytes for one, so it would be written as U+FFFD, the same bytes as `'�'`
 * itself and as any other lone surrogate: a signature of one would verify for the others, and a
 * protected value would read back changed. No HTTP status, as `ProtectedPayloadInvalidError`:
 * the text may come from a client or from the application itself.
 */
@ErrorDef(FQN, {
  message: 'A text given to the purpose {{purpose}} is not well-formed',
})
export class ProtectedTextMalformedError extends BaseError {}
