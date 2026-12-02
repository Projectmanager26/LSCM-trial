const rateLimitStore = new Map();
const WINDOW_MS = 60 * 1000;
const MAX_REQUESTS = 35;

export default async function handler(req, res) {
  const ip = req.headers['x-forwarded-for']?.split(',')[0] || req.socket?.remoteAddress || 'unknown';
  const action = req.body?.action || req.query?.action || 'general';
  const bucketKey = `${ip}:${action}`;
  const now = Date.now();

  const timestamps = (rateLimitStore.get(bucketKey) || []).filter(t => now - t < WINDOW_MS);
  if (timestamps.length >= MAX_REQUESTS) {
    res.setHeader('Retry-After', '60');
    return res.status(429).json({ ok: false, error: 'RATE_LIMIT_EXCEEDED' });
  }
  timestamps.push(now);
  rateLimitStore.set(bucketKey, timestamps);

  return res.status(200).json({
    ok: true,
    remainingQuota: MAX_REQUESTS - timestamps.length,
    timestamp: new Date().toISOString()
  });
}
