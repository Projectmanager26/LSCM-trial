const store = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQ = 30;

export default async function handler(req, res) {
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.socket?.remoteAddress || 'unknown';
  const action = (req.body?.action || req.query?.action || 'general').toString().slice(0, 40);
  const key = `${ip}:${action}`;
  const now = Date.now();

  const hits = (store.get(key) || []).filter(t => now - t < WINDOW_MS);
  if (hits.length >= MAX_REQ) {
    res.setHeader('Retry-After', '60');
    return res.status(429).json({ ok: false, error: 'RATE_LIMIT_EXCEEDED', retryAfter: 60 });
  }
  hits.push(now);
  store.set(key, hits);

  return res.status(200).json({
    ok: true,
    remaining: MAX_REQ - hits.length,
    timestamp: new Date().toISOString()
  });
}
