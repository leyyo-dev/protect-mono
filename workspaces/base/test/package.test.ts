import { describe, test, vi } from 'vitest';
import { strict as assert } from 'node:assert';
import { packageGuard, type DeveloperError } from '@leyyo/core';
import { testTool } from '@leyyo/core/testing';
import '@leyyo/protect';

describe('one copy per process', () => {
  test('[protect-t10] the key is set on globalThis under the shared symbol', () => {
    assert.equal(
      (globalThis as Record<symbol, unknown>)[Symbol.for('@leyyo/protect/registry')],
      true,
    );
    assert.equal(packageGuard.has('@leyyo/protect'), true);
  });

  test('[protect-t11] importing the package again throws a duplicate-package error with its name', async () => {
    vi.resetModules();
    packageGuard.$testReset('@leyyo/core');
    const error = await testTool.rejectionOf(import('@leyyo/protect'));
    assert.equal((error as DeveloperError).code, 'leyyo.core.package.duplicate');
    assert.equal((error as DeveloperError).params['packageName'], '@leyyo/protect');
  });
});
