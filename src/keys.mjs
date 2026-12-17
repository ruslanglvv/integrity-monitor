import {
  createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify,
} from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { sha256 } from './canonical.mjs';

// Key ID = first 16 hex chars of SHA-256 over the DER-encoded public key.
export function keyIdOf(publicKey) {
  return sha256(publicKey.export({ type: 'spki', format: 'der' })).slice(0, 16);
}

export function generateKeys(passphrase) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const encryption = passphrase ? { cipher: 'aes-256-cbc', passphrase } : {};
  return {
    keyId: keyIdOf(publicKey),
    publicPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privatePem: privateKey.export({ type: 'pkcs8', format: 'pem', ...encryption }),
  };
}

export async function writeKeyPair(directory, name, passphrase) {
  await mkdir(directory, { recursive: true });
  const keys = generateKeys(passphrase);
  const privatePath = join(directory, `${name}.key`);
  const publicPath = join(directory, `${name}.pub`);
  // 'wx' refuses to overwrite an existing key; 0600 keeps the private key owner-only.
  await writeFile(privatePath, keys.privatePem, { flag: 'wx', mode: 0o600 });
  await writeFile(publicPath, keys.publicPem, { flag: 'wx', mode: 0o644 });
  return { ...keys, privatePath, publicPath };
}

export async function loadPrivateKey(path, passphrase) {
  const pem = await readFile(path, 'utf8');
  if (pem.includes('ENCRYPTED') && !passphrase) {
    throw new Error('The signing key is encrypted: set IMON_KEY_PASSPHRASE.');
  }
  try {
    const key = createPrivateKey(passphrase ? { key: pem, passphrase } : pem);
    if (key.asymmetricKeyType !== 'ed25519') throw new Error('Signing key must be Ed25519.');
    return key;
  } catch (error) {
    if (/passphrase|decrypt|bad decrypt/i.test(error.message)) {
      throw new Error('Could not unlock the signing key: wrong or missing passphrase (IMON_KEY_PASSPHRASE).');
    }
    throw error;
  }
}

export async function loadPublicKey(path) {
  const pem = await readFile(path, 'utf8');
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== 'ed25519') throw new Error('Trust anchor must be an Ed25519 public key.');
  return key;
}

export function signBytes(privateKey, bytes) {
  return sign(null, bytes, privateKey).toString('base64');
}

export function verifyBytes(publicKey, bytes, signatureB64) {
  try {
    return verify(null, bytes, publicKey, Buffer.from(signatureB64, 'base64'));
  } catch {
    return false;
  }
}
