// The tenant directory: the tenant's ID, its identity map, its collection log,
// and one ledger per PR. The ID is set once on the first run and kept in
// tenant.json, so moving or renaming the directory doesn't change it. One run at
// a time holds the directory's lock.

import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { compareChangeIds, type ChangeId } from '@fieldstationsh/core';

const tenantId = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
/** A path segment that stays inside its directory: GitHub's owner and repository names fit. */
const segment = /^(?!\.{1,2}$)[A-Za-z0-9._-]+$/;

export type TenantDir = {
  readonly root: string;
  readonly id: string;
  readonly identityMap: string;
  readonly collectionLog: string;
};

/**
 * Opens the tenant directory, creating it when it doesn't exist. The first run needs
 * `idFlag`; later runs read the ID and refuse a flag that disagrees.
 */
export function openTenant(root: string, idFlag: string | undefined): TenantDir {
  if (idFlag !== undefined && !tenantId.test(idFlag)) {
    throw new Error(`--tenant-id ${JSON.stringify(idFlag)} must be letters, digits, '.', '_', or '-', starting with a letter or digit, up to 64`);
  }
  const file = join(root, 'tenant.json');
  let id: string;
  if (existsSync(file)) {
    const x = JSON.parse(readFileSync(file, 'utf8')) as { v?: unknown; id?: unknown };
    if (x.v !== 1 || typeof x.id !== 'string' || !tenantId.test(x.id) || Object.keys(x).length !== 2) {
      throw new Error(`${file} is not { v: 1, id }`);
    }
    if (idFlag !== undefined && idFlag !== x.id) {
      throw new Error(`${root} is tenant ${x.id}'s directory, not ${idFlag}'s`);
    }
    id = x.id;
  } else {
    if (idFlag === undefined) {
      throw new Error(`${root} has no tenant.json: name the tenant with --tenant-id on the first run`);
    }
    mkdirSync(root, { recursive: true });
    writeFileSync(file, `${JSON.stringify({ v: 1, id: idFlag })}\n`, { encoding: 'utf8', flag: 'wx' });
    id = idFlag;
  }
  return { root, id, identityMap: join(root, 'identity-map.json'), collectionLog: join(root, 'collection-log.jsonl') };
}

/** The PR's ledger file, `ledgers/<host>/<owner>/<repo>/<number>.jsonl`. Makes nothing. */
export function ledgerFile(tenant: TenantDir, change: ChangeId): string {
  for (const s of [change.host, change.owner, change.repo]) {
    if (!segment.test(s)) throw new Error(`${JSON.stringify(s)} can't name a ledger directory`);
  }
  if (!Number.isSafeInteger(change.number) || change.number < 1) throw new Error(`${change.number} is not a PR number`);
  return join(tenant.root, 'ledgers', change.host, change.owner, change.repo, `${change.number}.jsonl`);
}

/** The PR's ledger file, creating its directory. */
export function ledgerPath(tenant: TenantDir, change: ChangeId): string {
  const path = ledgerFile(tenant, change);
  mkdirSync(dirname(path), { recursive: true });
  return path;
}

const LEDGER_FILE_RE = /^([1-9]\d{0,14})\.jsonl$/;

/**
 * Lists all PR ledgers stored under `<tenant>/ledgers/<host>/<owner>/<repo>/<number>.jsonl`,
 * sorted deterministically by `(host, owner, repo, number)`. Refuses symlinks along the tree.
 */
export function listTenantLedgers(tenant: TenantDir): ChangeId[] {
  const ledgersRoot = join(tenant.root, 'ledgers');
  if (!existsSync(ledgersRoot)) return [];
  const rootLst = lstatSync(ledgersRoot);
  if (rootLst.isSymbolicLink() || !rootLst.isDirectory()) {
    throw new Error(`${ledgersRoot} must be a regular directory (symlinks are refused)`);
  }

  const found: ChangeId[] = [];
  const readRegularDir = (dirPath: string): string[] => {
    const lst = lstatSync(dirPath);
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      throw new Error(`Refusing symlink or non-directory inside tenant ledgers: ${dirPath}`);
    }
    return readdirSync(dirPath).sort();
  };

  for (const host of readRegularDir(ledgersRoot)) {
    if (!segment.test(host)) continue;
    const hostDir = join(ledgersRoot, host);
    if (lstatSync(hostDir).isSymbolicLink() || !lstatSync(hostDir).isDirectory()) {
      throw new Error(`Refusing symlink or non-directory inside tenant ledgers: ${hostDir}`);
    }
    for (const owner of readRegularDir(hostDir)) {
      if (!segment.test(owner)) continue;
      const ownerDir = join(hostDir, owner);
      if (lstatSync(ownerDir).isSymbolicLink() || !lstatSync(ownerDir).isDirectory()) {
        throw new Error(`Refusing symlink or non-directory inside tenant ledgers: ${ownerDir}`);
      }
      for (const repo of readRegularDir(ownerDir)) {
        if (!segment.test(repo)) continue;
        const repoDir = join(ownerDir, repo);
        if (lstatSync(repoDir).isSymbolicLink() || !lstatSync(repoDir).isDirectory()) {
          throw new Error(`Refusing symlink or non-directory inside tenant ledgers: ${repoDir}`);
        }
        for (const entry of readRegularDir(repoDir)) {
          const m = LEDGER_FILE_RE.exec(entry);
          if (m === null) continue;
          const filePath = join(repoDir, entry);
          const fileLst = lstatSync(filePath);
          if (fileLst.isSymbolicLink() || !fileLst.isFile()) {
            throw new Error(`Refusing symlink or non-regular ledger file: ${filePath}`);
          }
          const num = Number(m[1]);
          if (Number.isSafeInteger(num) && num >= 1) {
            found.push({ host, owner, repo, number: num });
          }
        }
      }
    }
  }

  found.sort(compareChangeIds);
  return found;
}

export const lockPath = (tenant: TenantDir): string => join(tenant.root, 'lock');

/**
 * Takes the directory's lock, or throws when another run holds it. Returns the
 * release. A run that crashed leaves the lock behind, and the error says to remove it.
 */
export function lockTenant(tenant: TenantDir): () => void {
  const lock = lockPath(tenant);
  try {
    writeFileSync(lock, `${process.pid}\n`, { encoding: 'utf8', flag: 'wx' });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
    throw new Error(`${lock} exists: another run holds the tenant directory. If none is running, a run stopped without releasing it; remove the file.`);
  }
  return () => rmSync(lock, { force: true });
}
