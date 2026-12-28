import { Injectable, logger, OnBootstrap, OnDrain, OnReady, settings, tasks } from '@leyyo/core';
import { keyRing } from './key-ring.ts';
import { ProtectSettings } from './protect.settings.ts';
import { FQN } from './leyyo/namespace.ts';

const log = logger.named(FQN.of('ProtectionHost'));

/** The refresh loop: a refresh every `ProtectSettings.refreshMs`. */
class RingRefresher {
  private _running: Promise<void> | undefined;
  private _isStopping = false;
  private _wake: (() => void) | undefined;

  start(): void {
    if (this._running !== undefined) {
      return;
    }
    this._isStopping = false;
    this._running = this._loop().catch((e: unknown) => {
      log.error('the refresh of the key ring stopped with an error', e);
    });
  }

  async stop(): Promise<void> {
    this._isStopping = true;
    this._wake?.();
    await this._running;
    this._running = undefined;
  }

  private async _loop(): Promise<void> {
    while (!this._hasStopped()) {
      const wait = Math.max(1, settings.get(ProtectSettings).refreshMs);
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, wait);
        this._wake = () => {
          clearTimeout(timer);
          resolve();
        };
      });
      this._wake = undefined;
      if (this._hasStopped()) {
        return;
      }
      try {
        await keyRing.refresh();
      } catch (e) {
        // The ring keeps its keys; the next round tries again.
        log.warn('a refresh of the key ring failed', e);
      }
    }
  }

  /** Read through a method, so a `stop` during a round is seen after it. */
  private _hasStopped(): boolean {
    return this._isStopping;
  }
}

/**
 * Puts data protection into the lifecycle: the key ring is loaded at bootstrap (its first key
 * made when the store has none), refreshed every `ProtectSettings.refreshMs` from the ready stage
 * (new keys, revocations, the rotation) and stopped at the drain. The store must be readable at
 * bootstrap; a store on another pool orders itself before this host (`@leyyo/protect-entity`).
 * Joins the application when the package is imported. Never call it yourself.
 */
@Injectable()
export class ProtectionHost {
  private readonly _refresher = new RingRefresher();

  /**
   * Loads the ring and makes its first key when needed.
   * @throws {DeveloperError} `leyyo.protect.memory-refused` and the other errors of `keyRing.load`.
   */
  @OnBootstrap()
  async load(): Promise<void> {
    // A dry run of a schema task (`leyyo run entity.schema --dry-run`, `core.schema --dry-run`)
    // only shows the plan and seals nothing; on an empty schema the ring's collection is not made
    // yet, so loading it would fail the plan of a first deploy.
    const request = tasks.requested;
    if (request?.name.endsWith('.schema') === true && request.args.includes('--dry-run')) {
      log.debug('the key ring is not loaded in a dry run of a schema task', { task: request.name });
      return;
    }
    await keyRing.refresh();
    log.debug('the key ring is loaded', {
      keys: keyRing.keys.length,
      defaultKey: keyRing.defaultKey?.id,
    });
  }

  /** Starts the refresh. */
  @OnReady()
  start(): Promise<void> {
    this._refresher.start();
    return Promise.resolve();
  }

  /** Stops the refresh. */
  @OnDrain()
  async stop(): Promise<void> {
    await this._refresher.stop();
  }
}
