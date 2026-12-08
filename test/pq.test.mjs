// The .vault format must stay symmetric-only: any asymmetric key operation
// would be breakable by Shor's algorithm and invalidate the post-quantum claim.
import { strict as assert } from 'node:assert';
import { readdir, readFile } from 'node:fs/promises';
import { describe, it } from 'node:test';

const dir = new URL('../src/js/', import.meta.url);
const sources = await Promise.all(
  (await readdir(dir)).filter((f) => f.endsWith('.js')).map(async (f) => [f, await readFile(new URL(f, dir), 'utf8')]),
);

// Vendor files are third-party data (wordlists, WASM) and not part of the
// format. The source files in src/js are the code that defines the claim.
const ASYMMETRIC = /\b(?:ECDH|ECDSA|Ed25519|RSA|X25519|ML-?KEM|P-?256|secp256k1|secp256r1)\b/i;

describe('post-quantum file encryption', () => {
  it('the source contains no asymmetric cryptography', () => {
    for (const [file, source] of sources)
      assert.doesNotMatch(source, ASYMMETRIC, `${file} uses asymmetric cryptography`);
  });
});
