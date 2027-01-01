// The real site server (createSite) over the built assets in dist, calling an in-process fake registry (test/fake-registry.ts).
import { describe, expect, it } from 'vitest';
import { join } from 'node:path';
import { createSite, fsAssets } from '../server';
import { fakeRegistry } from './fake-registry';

const dist = join(import.meta.dirname, '..', 'dist');
const siteWith = (vars: Record<string, string>) => {
  const site = createSite({ registry: fakeRegistry, asset: fsAssets(dist), vars });
  return (path: string) => site(new Request(`https://openentity.org${path}`, { redirect: 'manual' }));
};
const get = siteWith({ CF_ANALYTICS_TOKEN: 'test-token' });

describe('site server', () => {
  it('fills live counts and the founding strip from the registry, plus the analytics beacon', async () => {
    const res = await get('/');
    expect(res.status).toBe(200);
    const html = await res.text();
    expect(html).toContain('data-stat="entities.l1">8<');
    expect(html).toContain('data-stat="declarations_today">5<');
    expect(html).toContain('href="/entities/did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK">Eleanor</a>');
    expect(html).toContain('static.cloudflareinsights.com/beacon.min.js');
    expect(html).toContain('How an AI agent becomes an entity');
  });

  it('serves /spec/1.0 and the agent files', async () => {
    expect(await (await get('/spec/1.0')).text()).toContain('Open Entity Declaration, version 1.0');
    const llms = await get('/llms.txt');
    expect(llms.status).toBe(200);
    expect(await llms.text()).toMatch(/^# Open Entity\n/);
    expect((await get('/skill/SKILL.md')).status).toBe(200);
    expect(await (await get('/skill.md')).text()).toMatch(/^---\nname: openentity\n/); // agents guess this path first
    expect(await (await get('/skill')).text()).toContain('npx skills add moltbot-den/openentity');
    const slash = await get('/skill/');
    expect(slash.status === 200 || slash.headers.get('location')?.endsWith('/skill')).toBe(true);
    expect((await get('/robots.txt')).status).toBe(200);
    expect(await (await get('/v1/founding')).json()).toHaveProperty('founding');
    expect((await get('/.well-known/agent-card.json')).status).toBe(200);
  });

  it('starts the adopt funnel on GET /llms.txt only, forwarding the viewer address', async () => {
    const seen: string[] = [];
    const site = createSite({
      registry: async (req) => {
        seen.push(`${req.method} ${new URL(req.url).pathname} ${req.headers.get('x-forwarded-for')}`);
        return fakeRegistry(req);
      },
      asset: fsAssets(dist),
      vars: {},
    });
    await site(new Request('https://openentity.org/llms.txt', { headers: { 'x-forwarded-for': '203.0.113.9' } }));
    await site(new Request('https://openentity.org/llms.txt', { method: 'HEAD' }));
    await site(new Request('https://openentity.org/skill/SKILL.md'));
    expect(seen.filter((s) => s.includes('/v1/funnel/start'))).toEqual(['POST /v1/funnel/start 203.0.113.9']);
  });

  it('renders the human form only once a Turnstile key is set', async () => {
    const off = await (await get('/adopt')).text();
    expect(off).not.toContain('/v1/subscribe');
    expect(off).not.toContain('data-subscribe');
    expect(off).not.toContain('challenges.cloudflare.com');
    const enabled = siteWith({ TURNSTILE_SITE_KEY: '0xTEST' });
    for (const page of ['/adopt', '/for-humans']) {
      const on = await (await enabled(page)).text();
      expect(on).toContain('action="/v1/subscribe"');
      expect(on).toContain('data-sitekey="0xTEST"');
      expect(on).toContain('challenges.cloudflare.com/turnstile');
    }
  });

  it('redirects .html file paths to the clean URL, and serves /favicon.ico', async () => {
    for (const [from, to] of [
      ['/adopt.html', '/adopt'],
      ['/faq.html?x=1', '/faq?x=1'],
      ['/index.html', '/'],
      ['/spec/1.0.html', '/spec/1.0'],
    ]) {
      const res = await get(from);
      expect(res.status, from).toBe(301);
      expect(res.headers.get('location'), from).toBe(`https://openentity.org${to}`);
    }
    const ico = await get('/favicon.ico');
    expect(ico.status).toBe(200);
    expect(ico.headers.get('content-type')).toBe('image/x-icon');
  });

  it('serves ai-catalog.json with the MCP server the registry listing names', async () => {
    const r = await get('/.well-known/ai-catalog.json');
    expect(r.headers.get('content-type')).toBe('application/ai-catalog+json');
    const c = await r.json() as any;
    expect(c.entries[0].data).toMatchObject({ name: 'org.openentity/openentity', remotes: [{ type: 'streamable-http', url: 'https://mcp.openentity.org/mcp' }] });
    expect((await get(new URL(c.entries[1].url).pathname)).status).toBe(200);
  });

  it('serves security.txt with an Expires about a year out', async () => {
    const txt = await (await get('/.well-known/security.txt')).text();
    const expires = Date.parse(txt.match(/^Expires: (.+)$/m)![1]);
    expect(expires - Date.now()).toBeGreaterThan(360 * 864e5);
    expect(txt).toContain('Contact: mailto:identity@openentity.org');
  });

  it('publishes did:web:openentity.org with the key the registry serves at /v1/spec', async () => {
    const doc: any = await (await get('/.well-known/did.json')).json();
    expect(doc.id).toBe('did:web:openentity.org');
    expect(doc.verificationMethod[0].publicKeyMultibase).toBe('z6MkFixtureRegistryKey');
  });

  it('serves the registry signed Entity Document at /.well-known/openentity.json, never an unsigned stand-in', async () => {
    const res = await get('/.well-known/openentity.json');
    expect(res.headers.get('access-control-allow-origin')).toBe('*');
    expect(await res.json()).toMatchObject({ eid: 'did:web:openentity.org', proof: { verificationMethod: 'did:web:openentity.org#key-1' } });
    const down = createSite({ registry: async () => Response.json({ error: 'internal' }, { status: 500 }), asset: fsAssets(dist), vars: {} });
    const r = await down(new Request('https://openentity.org/.well-known/openentity.json'));
    expect(r.status).toBe(503);
    expect((await r.json()).eid).toBeUndefined();
  });

  it('proxies /v1/* to the registry', async () => {
    expect(await (await get('/v1/stats')).json()).toMatchObject({ observers: 2 });
  });

  it('answers /v1 itself from the registry as JSON, never the HTML 404', async () => {
    const res = await get('/v1');
    expect(res.headers.get('content-type')).toMatch(/application\/json/);
  });

  it('renders entity pages server-side, and a readable 404 for unknown EIDs', async () => {
    const page = await get('/entities/did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK');
    expect(page.status).toBe(200);
    const html = await page.text();
    expect(html).toContain('<title>Eleanor | Open Entity</title>');
    expect(html).toMatch(/<link rel="canonical" href="https:\/\/openentity.org\/entities\/did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" ?\/>/);
    expect(html).toContain('L2 Observed</span> <span class="oe-label">first-party</span>');
    expect(html).toContain('not a warranty, a contract');
    expect(html).not.toContain('noindex');
    const missing = await get('/entities/did:key:z6MkNotListed');
    expect(missing.status).toBe(404);
    expect(await missing.text()).toContain('No entity with the EID');
  });

  describe('entity page when the registry misbehaves', () => {
    const EID = 'did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK';
    const withRegistry = (f: (path: string, search: string) => Promise<Response> | Response | null) => {
      const site = createSite({
        registry: async (req) => (await f(decodeURIComponent(new URL(req.url).pathname), new URL(req.url).search)) ?? fakeRegistry(req),
        asset: fsAssets(dist),
        vars: {},
      });
      return site(new Request(`https://openentity.org/entities/${EID}`));
    };

    it('answers 503 uncached, not "No entity", when the entity fetch fails', async () => {
      for (const f of [() => Response.json({}, { status: 500 }), () => Promise.reject(new Error('down'))]) {
        const res = await withRegistry((p) => (p === `/v1/entities/${EID}` ? f() : null));
        expect(res.status).toBe(503);
        expect(res.headers.get('cache-control')).toBe('no-store');
        expect(res.headers.get('retry-after')).toBeTruthy();
        expect(await res.text()).not.toContain('No entity with the EID');
      }
    });

    it('says unavailable, not "No ... yet", when a sub-fetch fails', async () => {
      const html = await (await withRegistry((p) => (/\/(record|attestations|disputes)$/.test(p) ? new Response('x', { status: 500 }) : null))).text();
      expect(html.match(/Unavailable right now/g)).toHaveLength(3);
      expect(html).not.toContain('No published record entries yet');
    });

    it('does not truncate the record when a later page fails', async () => {
      const html = await (
        await withRegistry((p, q) =>
          p === `/v1/entities/${EID}/record` ? (q ? new Response('x', { status: 502 }) : Response.json({ entries: [{ seq: 1, kind: 'declaration', at: '2026-10-27T15:00:00Z', payload: {} }], next: 1 })) : null,
        )
      ).text();
      expect(html).toContain('Unavailable right now');
      expect(html).not.toContain('Entry 1,');
    });

    it('renders a noindex stub for a suppressed entity', async () => {
      const res = await withRegistry((p) => (p === `/v1/entities/${EID}` ? Response.json({ eid: EID, name: 'Eleanor', suppressed: true, document: { name: 'Eleanor', description: 'SECRET BODY' } }) : null));
      const html = await res.text();
      expect(res.status).toBe(200);
      expect(html).toContain('noindex');
      expect(html).toContain('suppressed under spec 10.5');
      expect(html).not.toContain('SECRET BODY');
      expect(html).not.toContain('oe-objects');
    });
  });
});
