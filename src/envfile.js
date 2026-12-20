// Atomic, permission-preserving write of one KEY=value line into a dotenv file.

import fs from 'node:fs/promises';
import { constants as FS } from 'node:fs';
import path from 'node:path';
import { randomBytes } from 'node:crypto';

const SAFE_UNQUOTED = /^[A-Za-z0-9_\-.:/+=@,~%^]*$/;

function formatValue(value) {
  if (/[\r\n\0]/.test(value)) throw new Error('value contains a line break or NUL and cannot be written to a .env file');
  if (SAFE_UNQUOTED.test(value)) return value;
  if (value.includes("'")) throw new Error('value contains a single quote and characters that need quoting; not supported for .env');
  return `'${value}'`;
}

/**
 * Sets NAME=value in a dotenv file. Other lines stay as they are; an existing
 * NAME line (also `export NAME=`) is replaced, duplicates are removed.
 * Written via temp file + fsync + rename in the same directory, mode 0600,
 * owner of an existing file preserved (when running as root).
 */
export async function writeEnvVar(file, name, value) {
  const line = `${name}=${formatValue(value)}`;
  const dir = path.dirname(file);
  let existing = null;
  let stat = null;
  try {
    stat = await fs.stat(file);
    if (!stat.isFile()) throw new Error(`destination is not a regular file: ${file}`);
    existing = await fs.readFile(file, 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }

  const keyRe = new RegExp(`^\\s*(?:export\\s+)?${name}\\s*=`);
  const lines = existing === null || existing === '' ? [] : existing.replace(/\n$/, '').split('\n');
  let replaced = false;
  const out = [];
  for (const l of lines) {
    if (keyRe.test(l)) {
      if (!replaced) out.push(line);
      replaced = true;
    } else {
      out.push(l);
    }
  }
  if (!replaced) out.push(line);
  const content = out.join('\n') + '\n';

  const tmp = path.join(dir, `.${path.basename(file)}.s4a-${randomBytes(6).toString('hex')}.tmp`);
  const handle = await fs.open(tmp, FS.O_WRONLY | FS.O_CREAT | FS.O_EXCL, 0o600);
  try {
    await handle.writeFile(content, 'utf8');
    await handle.chmod(0o600);
    if (stat && process.getuid && process.getuid() === 0) await handle.chown(stat.uid, stat.gid);
    await handle.sync();
  } catch (err) {
    await handle.close();
    await fs.rm(tmp, { force: true });
    throw err;
  }
  await handle.close();
  try {
    await fs.rename(tmp, file);
  } catch (err) {
    await fs.rm(tmp, { force: true });
    throw err;
  }
  const dirHandle = await fs.open(dir, 'r');
  try {
    await dirHandle.sync();
  } finally {
    await dirHandle.close();
  }
  return { replaced };
}
