/**
 * Zero-coupling Cordis bridge to `@wgq/dsh-auth` (`wgqAuth` service).
 * Allows `@wgq/dsh-2fa` to reuse the user's configured GitHub Private Repository
 * encrypted shard channel (`dsh-2fa.enc.json`) when `wgq-auth` is installed,
 * while remaining 100% functional standalone when `wgq-auth` is absent.
 */

const authWatchers = new WeakMap();

function asAuthHandle(value) {
  if (!value || typeof value !== 'object') return undefined;
  return typeof value.getStatus === 'function' ? value : undefined;
}

export function isShardChannelCompatible(handle) {
  return Boolean(
    handle
    && typeof handle.getShardChannelStatus === 'function'
    && typeof handle.pullPluginShard === 'function'
    && typeof handle.pushPluginShard === 'function',
  );
}

export function attachAuthWatcher(ctx, onStateChanged = null) {
  if (!ctx || typeof ctx !== 'object') return;
  if (authWatchers.has(ctx)) return;
  const state = { scoped: undefined };
  authWatchers.set(ctx, state);

  if (typeof ctx.inject === 'function') {
    try {
      ctx.inject(['wgqAuth'], (scoped) => {
        state.scoped = scoped;
        if (typeof onStateChanged === 'function') {
          try {
            onStateChanged({ available: true });
          } catch {
            // isolate callback errors
          }
        }
      });
    } catch {
      // Optional service: ignore if wgqAuth is not installed
    }
  }

  if (typeof ctx.on === 'function' && typeof onStateChanged === 'function') {
    try {
      ctx.on('wgq-auth/state-changed', (detail) => {
        try {
          onStateChanged(detail || {});
        } catch {
          // isolate callback errors
        }
      });
    } catch {
      // ignore if event bus is unavailable
    }
  }
}

export function resolveWgqAuthHandle(ctx, explicitHandle = null) {
  const explicit = asAuthHandle(explicitHandle);
  if (explicit) return explicit;
  if (!ctx || typeof ctx !== 'object') return undefined;
  if (typeof ctx.get === 'function') {
    const direct = asAuthHandle(ctx.get('wgqAuth'));
    if (direct) return direct;
  }
  if (ctx.wgqAuth) {
    const prop = asAuthHandle(ctx.wgqAuth);
    if (prop) return prop;
  }
  const watched = authWatchers.get(ctx)?.scoped;
  if (watched && typeof watched.get === 'function') {
    return asAuthHandle(watched.get('wgqAuth'));
  }
  return undefined;
}
