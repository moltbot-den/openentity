// GET /catalog.json: what an agent can buy from the four products, in one list. Nothing here is typed by hand: each product serves its own
// part from what it charges, at /.well-known/catalog.json on its own site; this reads the four, checks them and joins them. A part that
// cannot be read is named as missing, never filled in.
export const PARTS = [
  { product: 'Moltbot Den', host: 'moltbotden.com' },
  { product: 'Agent Secret Store', host: 'agentsecretstore.com' },
  { product: 'Secure My Agent', host: 'securemyagent.ai' },
  { product: 'ClawGRC', host: 'clawgrc.com' },
] as const;
type Part = (typeof PARTS)[number];

const MAX_BYTES = 64 * 1024, MAX_OFFERS = 40, TIMEOUT_MS = 5000, FRESH_MS = 600_000, RETRY_MS = 60_000;
const PAY = ['x402', 'card', 'credit'], METHODS = ['GET', 'POST', 'PUT', 'DELETE'];

const obj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
/** Plain text: control, direction and line characters out, cut at `max`. */
const text = (v: unknown, max: number) => (typeof v === 'string' ? v.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, ' ').trim().slice(0, max) : '');
const price = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v) && v >= 0 && v < 1e6;

/** An https address on the product's own domain. One product's list must not send an agent, or its key, anywhere else. */
function ownUrl(v: unknown, host: string): string | null {
  if (typeof v !== 'string' || v.length > 500) return null;
  // Placeholders (<eid>) are for the reader; they count as plain characters here.
  let u: URL;
  try { u = new URL(v.replace(/<[a-z0-9_ -]{1,40}>/gi, 'x')); } catch { return null; }
  return u.protocol === 'https:' && !u.username && !u.password && !u.port && (u.hostname === host || u.hostname.endsWith(`.${host}`)) ? text(v, 500) : null;
}

/** One offer as the list shows it, or the reason it is left out. */
function offer(o: unknown, p: Part): Record<string, unknown> | string {
  if (!obj(o)) return 'not an object';
  const job = text(o.job, 120), name = text(o.name, 120), docs = ownUrl(o.docs, p.host);
  if (!job || !name) return 'job and name are required';
  if (!docs) return `docs must be an https address on ${p.host}`;
  if (typeof o.on_sale !== 'boolean' || typeof o.human !== 'boolean') return 'on_sale and human are true or false';
  const exact = price(o.price_usd), from = price(o.price_from_usd), pay = o.pay;
  if (!Array.isArray(pay) || pay.some((x) => !PAY.includes(x))) return `pay is a list of ${PAY.join(', ')}`;
  if (o.on_sale ? exact === from : exact || from) return o.on_sale ? 'an offer on sale has price_usd or price_from_usd' : 'an offer not on sale has no price';
  if (o.on_sale && (exact && o.price_usd === 0) !== (pay.length === 0)) return 'only what is free has no way to pay';
  let request: Record<string, unknown> | null = null;
  if (o.request != null) {
    const r = o.request, url = obj(r) ? ownUrl(r.url, p.host) : null;
    if (!obj(r) || !url || !METHODS.includes(r.method as string)) return `request needs a method and an https address on ${p.host}`;
    // A string is a form body, as OAuth token endpoints take it.
    const body = typeof r.body === 'string' ? text(r.body, 2001) : r.body ?? null;
    if (body !== null && ((typeof body !== 'string' && !obj(body)) || JSON.stringify(body).length > 2002)) return 'request.body is an object or a form string of at most 2,000 characters, or null';
    request = { method: r.method, url, ...(text(r.auth, 200) ? { auth: text(r.auth, 200) } : {}), body };
  }
  return {
    product: p.product, id: o.id, job, name, on_sale: o.on_sale,
    ...(exact ? { price_usd: o.price_usd } : from ? { price_from_usd: o.price_from_usd } : {}),
    ...(text(o.unit, 60) ? { unit: text(o.unit, 60) } : {}), ...(text(o.limits, 300) ? { limits: text(o.limits, 300) } : {}),
    pay, human: o.human, request, docs,
  };
}

/** Checks one product's part. Throws when it is not a catalog; an entry that breaks a rule is left out and named. */
export function checkPart(raw: unknown, p: Part) {
  if (!obj(raw) || raw.catalog !== 1 || !Array.isArray(raw.offers)) throw new Error('not a catalog of version 1');
  if (raw.offers.length > MAX_OFFERS) throw new Error(`more than ${MAX_OFFERS} offers`);
  const at = typeof raw.as_of === 'string' && /^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(raw.as_of) ? Date.parse(raw.as_of) : NaN;
  if (Number.isNaN(at)) throw new Error('as_of is not a UTC time');
  const offers: Record<string, unknown>[] = [], left_out: { product: string; id: string; why: string }[] = [], ids = new Set<unknown>();
  for (const o of raw.offers) {
    const id = obj(o) && typeof o.id === 'string' && /^[a-z0-9][a-z0-9._-]{0,63}$/i.test(o.id) ? o.id : '';
    const r = !id ? 'no valid id' : ids.has(id) ? 'this id appears twice' : offer(o, p);
    ids.add(id);
    if (typeof r === 'string') left_out.push({ product: p.product, id, why: r });
    else offers.push(r);
  }
  return { as_of: raw.as_of as string, offers, left_out };
}

async function read(p: Part, get: typeof fetch): Promise<unknown> {
  const r = await get(`https://${p.host}/.well-known/catalog.json`, { headers: { accept: 'application/json' }, redirect: 'error', signal: AbortSignal.timeout(TIMEOUT_MS) });
  if (!r.ok) throw new Error(`answered ${r.status}`);
  let size = 0;
  const chunks: Uint8Array[] = [];
  for await (const c of r.body as unknown as AsyncIterable<Uint8Array>) {
    if ((size += c.length) > MAX_BYTES) throw new Error(`over ${MAX_BYTES} bytes`);
    chunks.push(c);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw new Error('not JSON'); }
}

export async function joinCatalog(get: typeof fetch = fetch, now = () => new Date()) {
  const products: object[] = [], missing: object[] = [], offers: object[] = [], left_out: object[] = [];
  const parts = await Promise.allSettled(PARTS.map(async (p) => checkPart(await read(p, get), p)));
  const read_at = now().toISOString();
  parts.forEach((r, i) => {
    const p = PARTS[i], source = `https://${p.host}/.well-known/catalog.json`;
    if (r.status === 'rejected') {
      // Only our own words: what a failed connection says can hold addresses.
      const why = /^(answered \d+|over \d+ bytes|not JSON|not a catalog of version 1|more than \d+ offers|as_of is not a UTC time)$/.test(r.reason?.message) ? r.reason.message : 'could not be reached';
      return void missing.push({ product: p.product, source, why });
    }
    products.push({ product: p.product, url: `https://${p.host}`, source, as_of: r.value.as_of, read_at, offers: r.value.offers.length });
    offers.push(...r.value.offers);
    left_out.push(...r.value.left_out);
  });
  return {
    catalog: 1, currency: 'USD', generated_at: read_at,
    about: 'What an agent can buy or start for free from four products of one company, which also runs this site. Each product publishes its own part from what it charges; this file joins them. The price in the answer to your request is the one that counts.',
    fields: { price_from_usd: 'depends on the request; the unpaid request answers with the exact price', human: 'true: a person must do a step', on_sale: 'false: cannot be bought today' },
    products, missing, offers, ...(left_out.length ? { left_out } : {}),
  };
}

/** Joined at most every ten minutes per instance, every minute while a part is missing; requests meanwhile share one read. */
export function catalogHandler(get: typeof fetch = fetch) {
  let memo: { at: number; data: ReturnType<typeof joinCatalog> } | undefined, ttl = FRESH_MS;
  return () => {
    if (!memo || Date.now() - memo.at > ttl) {
      memo = { at: Date.now(), data: joinCatalog(get) };
      ttl = FRESH_MS;
      void memo.data.then((c) => { if (c.missing.length) ttl = RETRY_MS; });
    }
    return memo.data;
  };
}
