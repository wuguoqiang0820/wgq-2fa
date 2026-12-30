import os from 'node:os';
import path from 'node:path';

export function resolveHomeDir(homeDir) {
  return homeDir || process.env.HOME || process.env.USERPROFILE || os.homedir();
}

export function expandHomePath(rawPath, homeDir) {
  const s = String(rawPath || '').trim();
  if (!s) return '';
  if (s === '~') return resolveHomeDir(homeDir);
  if (s.startsWith('~/') || s.startsWith('~\\')) {
    return path.join(resolveHomeDir(homeDir), s.slice(2));
  }
  return s;
}

export function resolveDataDir(customDir, env = process.env, homeDir) {
  if (customDir) return path.resolve(customDir);
  if (env.DSH_2FA_DIR && env.DSH_2FA_DIR.trim()) {
    return path.resolve(expandHomePath(env.DSH_2FA_DIR.trim(), resolveHomeDir(homeDir)));
  }
  return path.join(resolveHomeDir(homeDir), '.dsh-2fa');
}

export function resolveVaultPath(dataDir) {
  return path.join(dataDir, 'vault.enc.json');
}

export function resolvePolicyPath(dataDir) {
  return path.join(dataDir, 'policy.json');
}

export function resolveAuditPath(dataDir) {
  return path.join(dataDir, 'audit.jsonl');
}

export function resolveSealKeyPath(dataDir) {
  return path.join(dataDir, '.seal-key');
}

export function resolveCloudSyncConfigPath(dataDir) {
  return path.join(dataDir, 'cloud-sync.json');
}

export function resolveCloudSyncSecretPath(dataDir) {
  return path.join(dataDir, 'cloud-sync-secret.enc.json');
}
