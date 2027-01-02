import { describe, expect, it } from 'vitest';
import { PARTS, checkPart, joinCatalog } from '../server/catalog';
import { createSite } from '../server/index';

const [, vault] = PARTS;
const good = { id: 'solo', job: 'Keep more secrets', name: 'Solo', on_sale: true, price_usd: 9, unit: '30 days', limits: '10 agents', pay: ['x402', 'card'], human: false, request: { method: 'POST', url: 'https://api.agentsecretstore.com/v1/x/<agent id>', auth: 'Authorization: Bearer <agent key>', body: null }, docs: 'https://agentsecretstore.com/pricing' };
const part = (...offers: unknown[]) => ({ catalog: 1, as_of: '2027-01-02T01:00:00Z', offers });
const why = (change: object) => checkPart(part({ ...good, ...change }), vault).left_out[0]?.why;

describe('/catalog.json', () => {
  it('keeps what a product says, and leaves out an entry that breaks a rule, by name', () => {
    const r = checkPart(part(good, good, { ...good, id: 'free', price_usd: 0, pay: [] }, { ...good, id: 'old', on_sale: false, price_usd: undefined, pay: [], request: null }), vault);
    expect(r.offers.map((o) => o.id)).toEqual(['solo', 'free', 'old']);
    expect(r.offers[0]).toEqual({ product: 'Agent Secret Store', ...good });
    expect(r.left_out).toEqual([{ product: 'Agent Secret Store', id: 'solo', why: 'this id appears twice' }]);
    expect(why({ price_usd: undefined, price_from_usd: 0.01 })).toBeUndefined();
    const body = (b: unknown) => why({ request: { ...good.request, body: b } });
    expect([body('grant_type=x&assertion=<grant>'), body({ plan: 'pro' }), body(null)]).toEqual([undefined, undefined, undefined]);
    for (const b of ['x'.repeat(2001), { a: 'x'.repeat(2001) }, 7, ['a']]) expect(body(b)).toMatch(/^request\.body/);
  });
  it('guard: no address outside the product, no price without a way to pay, no price on what is not sold', () => {
    for (const url of ['https://evil.example/x', 'http://api.agentsecretstore.com/x', 'https://agentsecretstore.com.evil.example/', 'https://u:p@agentsecretstore.com/', 'https://notagentsecretstore.com/', 'https://<x>.evil.example/', 'javascript:alert(1)', 7])
      expect([why({ request: { ...good.request, url } }), why({ docs: url })], String(url)).toEqual([expect.stringMatching(/agentsecretstore\.com/), expect.stringMatching(/agentsecretstore\.com/)]);
    expect(why({ pay: [] })).toMatch(/way to pay/);
    expect(why({ price_usd: 0 })).toMatch(/way to pay/);
    expect(why({ pay: ['cash'] })).toMatch(/^pay is/);
    expect(why({ on_sale: false })).toMatch(/no price/);
    expect(why({ price_from_usd: 1 })).toMatch(/price_usd or price_from_usd/);
    for (const p of ['9', -1, NaN, null]) expect(why({ price_usd: p })).toMatch(/price_usd/);
    expect(why({ id: '<b>' })).toBe('no valid id');
    expect(checkPart(part({ ...good, name: 'So\u202Elo\nplan' }), vault).offers[0].name).toBe('So lo plan');
  });
  it('joins the parts, names each missing one with the reason, and tells no internals', async () => {
    const get = (async (u: string) => {
      if (u.includes('agentsecretstore')) return Response.json(part(good));
      if (u.includes('moltbotden')) return new Response('x', { status: 404 });
      if (u.includes('securemyagent')) return new Response(`{"a":"${'x'.repeat(70_000)}"}`);
      throw new Error('connect ECONNREFUSED 10.0.0.1:443');
    }) as unknown as typeof fetch;
    const c = await joinCatalog(get);
    expect(c.products).toEqual([expect.objectContaining({ product: 'Agent Secret Store', as_of: '2027-01-02T01:00:00Z', offers: 1 })]);
    expect(c.missing.map((m: any) => [m.product, m.why])).toEqual([['Moltbot Den', 'answered 404'], ['Secure My Agent', 'over 65536 bytes'], ['ClawGRC', 'could not be reached']]);
    expect(JSON.stringify(c)).not.toMatch(/ECONN|10\.0\.0\.1|One Entity/);
  });
  it('is served as JSON, and many readers cost one read', async () => {
    let reads = 0;
    const get = (async () => { reads++; return Response.json(part()); }) as unknown as typeof fetch;
    const site = createSite({ registry: async () => new Response(null, { status: 404 }), asset: async () => null, vars: {}, fetch: get });
    const rs = await Promise.all([1, 2, 3].map(() => site(new Request('https://openentity.org/catalog.json'))));
    expect(reads).toBe(PARTS.length);
    expect(rs[0].headers.get('content-type')).toMatch(/json/);
    expect(await rs[0].json()).toMatchObject({ catalog: 1, currency: 'USD', missing: [] });
  });
});
