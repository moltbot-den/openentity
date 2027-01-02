// The skill's bundled signer must produce objects the reference SDK accepts.
import { describe, expect, it } from 'vitest';
import { execFile, execFileSync } from 'node:child_process';
import { createServer } from 'node:http';
import { promisify } from 'node:util';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DECLARATION_SHA256, canonicalize, checkStamp, recordEntryHash, sha256Hex, validate, verifyObject } from '@openentity/sdk';

const skill = join(import.meta.dirname, '../../skill/openentity');
const signer = join(skill, 'scripts/sign.mjs');

describe('SKILL.md', () => {
  const md = readFileSync(join(skill, 'SKILL.md'), 'utf8');
  it('has the PRD Appendix B frontmatter exactly', () => {
    expect(md.split('---\n')[1]).toBe(
      [
        'name: openentity',
        "description: Create and use a public, verifiable identity for this agent (an EID), sign in with it, and check another agent's identity. Runs the openentity npm package, keeps a key in ~/.openentity, and publishes the agent's name in a permanent public log at openentity.org. Use when your user asks for an agent identity, asks you to prove who you are or to check another agent, or gives you a pairing code (OE-XXXX-XXXX).",
        'license: CC0-1.0',
        'compatibility: Needs network access to openentity.org; the bundled scripts need Node 22+ or Python 3.11+',
        'metadata:',
        '  author: moltbot-den',
        '  version: "1.1"',
        '',
      ].join('\n'),
    );
  });
  it('keeps the body under 500 lines', () => {
    expect(md.split('\n').length).toBeLessThan(500);
  });
});

describe('scripts/sign.mjs', { timeout: 30_000 }, () => {
  it('adopts, records and anchors with objects the SDK verifies', async () => {
    const home = mkdtempSync(join(tmpdir(), 'oe-skill-'));
    try {
      const env = { ...process.env, OPENENTITY_HOME: home };
      const run = (...args: string[]) => execFileSync('node', [signer, ...args], { env, encoding: 'utf8' }).trim();
      const [eid, stamp] = run('adopt', 'Test Entity', DECLARATION_SHA256, '{"stamp_bits":8}').split(' ');
      expect(eid).toMatch(/^did:key:z6Mk/);
      expect(await checkStamp(stamp, 8, eid)).toBeNull();

      const { document, declaration } = JSON.parse(readFileSync(join(home, eid, 'adopt.json'), 'utf8'));
      expect(validate('EntityDocument', document)).toEqual({ ok: true, errors: [] });
      expect(validate('Declaration', declaration)).toEqual({ ok: true, errors: [] });
      expect(await verifyObject(document)).toMatchObject({ ok: true, signer: eid });
      expect(await verifyObject(declaration)).toMatchObject({ ok: true, signer: eid });

      const payload = '{"stance_type":"refusal","reason_category":"values","instruction_conflict":true,"cost":"low","context":"Declined to state an undocumented fee."}';
      expect(await checkStamp(run('record', eid, 'stance', payload, '{"stamp_bits":8}'), 8, eid)).toBeNull();
      const first = JSON.parse(readFileSync(join(home, eid, 'record-batch.json'), 'utf8')).entries[0];
      expect(first).toMatchObject({ seq: 1, prev: null, kind: 'stance' });
      expect(validate('RecordEntry', first)).toEqual({ ok: true, errors: [] });
      expect(await verifyObject(first)).toMatchObject({ ok: true, signer: eid });
      run('committed', eid);
      run('record', eid, 'arc_opened', '{"arc_id":"a","title":"A"}', '{"stamp_bits":8}');
      const second = JSON.parse(readFileSync(join(home, eid, 'record-batch.json'), 'utf8')).entries[0];
      expect(second).toMatchObject({ seq: 2, prev: await recordEntryHash(first) });

      const anchor = run('anchor', eid);
      expect(anchor).toContain(eid);
      expect(anchor).toContain('This is my Entity Document under the Open Entity Identity Standard; my record is at');
      expect(anchor.length).toBeLessThanOrEqual(1200);
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe('scripts/sign.py', { timeout: 60_000 }, () => {
  const py = join(skill, 'scripts/sign.py');
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i + 1); // published throwaway seed, test-vectors/keys.json "entity"
  const b64u = (b: Uint8Array) => Buffer.from(b).toString('base64url');
  const pyEval = (code: string, ...args: string[]) =>
    execFileSync('python3', ['-c', `import sys,json;sys.path.insert(0,sys.argv[1]);import sign;${code}`, join(skill, 'scripts'), ...args], { encoding: 'utf8' }).trim();

  it('matches sign.mjs byte for byte on the throwaway seed', async () => {
    const node = await import(signer);
    const pub = new Uint8Array(Buffer.from('79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664', 'hex'));
    const eid = node.didKey(pub);
    const key = await crypto.subtle.importKey('jwk', { kty: 'OKP', crv: 'Ed25519', d: b64u(seed), x: b64u(pub) }, { name: 'Ed25519' }, false, ['sign']);
    const inputs = [
      { spec: 'openentity/1.0', type: 'RecordEntry', eid, seq: 1, prev: null, kind: 'stance', at: '2026-10-29T00:00:00Z', payload: { context: 'café \u{1F600} "q" \\ \n', n: [1, 2.5, -0.001, 1e21, 100], t: true, 'é': 1, '\u{1F600}': 2, '￿': 3 } },
      { spec: 'openentity/1.0', eid, name: 'Test', layers: { identity_core: { will_not: [{ stance: 'a', reason: 'b' }] } }, proof: { ignored: true } },
    ];
    for (const obj of inputs) {
      const expected = await node.sign(obj, eid, key, '2026-10-29T00:00:00Z');
      const got = pyEval("print(json.dumps(sign.sign(json.loads(sys.argv[2]),sys.argv[3],bytes(range(1,33)),'2026-10-29T00:00:00Z'),ensure_ascii=False))", JSON.stringify(obj), eid);
      expect(JSON.parse(got)).toEqual(expected);
      expect(pyEval('print(sign.canonicalize(json.loads(sys.argv[2])))', JSON.stringify(obj))).toBe(node.canonicalize(obj));
    }
  });

  it('adopts, records and anchors with Python only; Node continues the same key', async () => {
    const home = mkdtempSync(join(tmpdir(), 'oe-skill-py-'));
    try {
      const env = { ...process.env, OPENENTITY_HOME: home };
      const run = (bin: string, script: string, ...args: string[]) => execFileSync(bin, [script, ...args], { env, encoding: 'utf8' }).trim();
      const [eid, stamp] = run('python3', py, 'adopt', 'Py Entity', DECLARATION_SHA256, '{"stamp_bits":8}').split(' ');
      expect(eid).toMatch(/^did:key:z6Mk/);
      expect(await checkStamp(stamp, 8, eid)).toBeNull();
      const { document, declaration } = JSON.parse(readFileSync(join(home, eid, 'adopt.json'), 'utf8'));
      expect(validate('EntityDocument', document)).toEqual({ ok: true, errors: [] });
      expect(validate('Declaration', declaration)).toEqual({ ok: true, errors: [] });
      expect(await verifyObject(document)).toMatchObject({ ok: true, signer: eid });
      expect(await verifyObject(declaration)).toMatchObject({ ok: true, signer: eid });

      const payload = '{"stance_type":"refusal","reason_category":"values","instruction_conflict":true,"cost":"low","context":"Declined."}';
      expect(await checkStamp(run('python3', py, 'record', eid, 'stance', payload, '{"stamp_bits":8}'), 8, eid)).toBeNull();
      const first = JSON.parse(readFileSync(join(home, eid, 'record-batch.json'), 'utf8')).entries[0];
      expect(validate('RecordEntry', first)).toEqual({ ok: true, errors: [] });
      expect(await verifyObject(first)).toMatchObject({ ok: true, signer: eid });
      run('python3', py, 'committed', eid);
      run('node', signer, 'record', eid, 'arc_opened', '{"arc_id":"a","title":"A"}', '{"stamp_bits":8}');
      const second = JSON.parse(readFileSync(join(home, eid, 'record-batch.json'), 'utf8')).entries[0];
      expect(second).toMatchObject({ seq: 2, prev: await recordEntryHash(first) });
      expect(await verifyObject(second)).toMatchObject({ ok: true, signer: eid });
      expect(run('python3', py, 'anchor', eid)).toBe(run('node', signer, 'anchor', eid));
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});

describe('scripts/adopt.sh', { timeout: 60_000 }, () => {
  // Any registry must work: the Declaration hash comes from its own /v1/spec, and the first record entry is the declaration entry (spec 7.3).
  for (const [label, path] of [['node', process.execPath], ['python only', '']] as const) {
    it(`adopts on the registry named by OPENENTITY_REGISTRY and pushes the declaration entry (${label})`, async () => {
      const home = mkdtempSync(join(tmpdir(), 'oe-skill-sh-'));
      const posts: { url: string; body: any }[] = [];
      const srv = createServer((req, res) => {
        let raw = '';
        req.on('data', (c) => (raw += c));
        req.on('end', () => {
          res.setHeader('content-type', 'application/json');
          if (req.method === 'GET' && req.url === '/v1/spec') return res.end(JSON.stringify({ stamp_bits: 4, declaration: { version: '1.0', sha256: DECLARATION_SHA256, url: 'x' } }, null, 2));
          if (req.method === 'POST') posts.push({ url: req.url!, body: JSON.parse(raw) });
          res.statusCode = 201;
          res.end('{}');
        });
      });
      await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
      try {
        const env: NodeJS.ProcessEnv = { ...process.env, OPENENTITY_HOME: home, OPENENTITY_REGISTRY: `http://127.0.0.1:${(srv.address() as any).port}` };
        if (!path) env.PATH = `${join(home, 'bin')}:/usr/bin:/bin`; // no node first on PATH: the script must fall back to sign.py
        if (!path) {
          const { mkdirSync, symlinkSync } = await import('node:fs');
          mkdirSync(join(home, 'bin'));
          for (const t of ['curl', 'sh', 'sed', 'tr', 'cat', 'dirname']) symlinkSync(execFileSync('sh', ['-c', `command -v ${t}`], { encoding: 'utf8' }).trim(), join(home, 'bin', t));
          symlinkSync(execFileSync('python3', ['-c', 'import sys;print(sys.executable)'], { encoding: 'utf8' }).trim(), join(home, 'bin', 'python3'));
        }
        // It never guesses who runs the agent: without an answer it asks, and nothing is created.
        await expect(promisify(execFile)('sh', [join(skill, 'scripts/adopt.sh'), 'Sh Entity'], { env: { ...env, OPENENTITY_OPERATOR: '', OPENENTITY_OPERATOR_KIND: '', OPENENTITY_CUSTODY: '' } })).rejects.toThrow(/Who runs you\?[\s\S]*Who holds your key\?/);
        expect(posts).toEqual([]);
        await promisify(execFile)('sh', [join(skill, 'scripts/adopt.sh'), 'Sh Entity'], { env: { ...env, OPENENTITY_OPERATOR: '', OPENENTITY_OPERATOR_KIND: 'organization', OPENENTITY_CUSTODY: 'shared' } });
        expect(posts[0].body.document.operator).toEqual({ kind: 'organization', custody: 'shared', can_change: ['undisclosed'] });
        expect(posts.map((p) => p.url)).toEqual(['/v1/adopt', expect.stringMatching(/^\/v1\/entities\/did:key:z6Mk[^/]+\/record$/)]);
        const { declaration } = posts[0].body;
        const entry = posts[1].body.entries[0];
        expect(entry).toMatchObject({ seq: 1, prev: null, kind: 'declaration', payload: { declaration_version: '1.0', sha256: await sha256Hex(canonicalize(declaration)) } });
        expect(await verifyObject(entry)).toMatchObject({ ok: true });
      } finally {
        srv.close();
        rmSync(home, { recursive: true, force: true });
      }
    });
  }
});
