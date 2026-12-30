/**
 * @wgq/dsh-2fa — DSH Host entry (Cordis plugin).
 *
 * ZERO-BOOT-COST & LOCAL-SEALED ENCRYPTION DESIGN:
 * - No subprocesses, no network calls during `apply(ctx)`.
 * - Synchronously registers the decoupled Cordis service `wgq2fa` (`ctx.provide('wgq2fa', service)`),
 *   allowing consumer plugins to list 2FA metadata or request live OTP codes under strict policy & audit.
 * - Automatically zeros in-memory cryptographic key material on plugin disposal.
 */
import { attachConnectionWatcher } from './lib/admission.js';
import { API_PREFIX, create2faApiHandler } from './lib/api-router.js';
import { attachAuthWatcher } from './lib/auth-bridge.js';
import { createWgq2faService, SERVICE_NAME } from './lib/service.js';
import { TotpVaultSessionManager } from './lib/session-manager.js';

export const name = '@wgq/dsh-2fa';
export const provide = [SERVICE_NAME];

export function apply(ctx, config = {}) {
  attachConnectionWatcher(ctx);
  attachAuthWatcher(ctx);

  const safeEmit = (eventName, payload) => {
    try {
      if (typeof ctx.emit === 'function') {
        ctx.emit(eventName, payload);
      }
    } catch {
      // isolate event listener failures
    }
  };

  const sessionManager = new TotpVaultSessionManager({
    ctx,
    dataDir: config?.dataDir || undefined,
    onStateChange: (status) => {
      safeEmit('wgq-2fa/state-changed', {
        state: status.state,
        unlocked: status.unlocked,
        protectionMode: status.protectionMode,
        expiresAt: status.expiresAt,
      });
    },
    onInventoryChange: (detail) => {
      safeEmit('wgq-2fa/inventory-changed', detail);
    },
  });

  const tfaService = createWgq2faService(sessionManager);

  // 1. Provide decoupled Cordis service (`ctx.get('wgq2fa')` / `ctx.inject(['wgq2fa'], ...)`)
  if (typeof ctx.provide === 'function') {
    const disposeProvide = ctx.provide(SERVICE_NAME, tfaService);
    if (typeof ctx.effect === 'function') {
      ctx.effect(() => () => {
        if (typeof disposeProvide === 'function') disposeProvide();
      }, 'wgq-2fa: provide wgq2fa');
    }
  } else if (ctx && typeof ctx === 'object') {
    ctx[SERVICE_NAME] = tfaService;
  }

  // 2. Always zero in-memory keys when plugin unloads or reloads
  if (typeof ctx.effect === 'function') {
    ctx.effect(() => () => {
      sessionManager.dispose();
    }, 'wgq-2fa: dispose vault session');
  }

  // 3. Warm local encrypted vault asynchronously (zero network I/O)
  queueMicrotask(() => {
    void sessionManager.ensureReady().catch(() => {});
  });

  // 4. Lazily attach HTTP management API on webServer (non-blocking)
  const registerWeb = (targetCtx) => {
    const webServer = typeof targetCtx.get === 'function' ? targetCtx.get('webServer') : targetCtx.webServer;
    if (!webServer || typeof webServer.register !== 'function') return;

    const handler = create2faApiHandler(ctx, sessionManager);
    targetCtx.effect(() => {
      let dispose;
      try {
        dispose = webServer.register({
          kind: 'prefix',
          path: API_PREFIX,
          auth: 'required',
          handler,
        });
      } catch (err) {
        console.warn('[wgq-2fa] failed to register web route:', err?.message || err);
        return undefined;
      }
      return () => {
        if (typeof dispose === 'function') dispose();
      };
    }, 'wgq-2fa: web api route');
  };

  if (typeof ctx.inject === 'function') {
    ctx.inject(['webServer'], (scoped) => {
      registerWeb(scoped);
    });
  } else {
    registerWeb(ctx);
  }
}
