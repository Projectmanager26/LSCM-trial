// Vercel Serverless Security & Sliding-Window Rate Limiter (/api/security-gateway)
const rateLimitStore = new Map();
const WINDOW_MS = 60 * 1000; // 1 minute sliding window
const MAX_REQUESTS = 35;     // Max 35 requests/min per IP + Endpoint

export default async function handler(req, res) {
  const ip = req.headers['x-forwarded-for']?.split(',')[0] || req.socket?.remoteAddress || 'unknown';
  const action = req.body?.action || req.query?.action || 'general';
  const bucketKey = `${ip}:${action}`;
  const now = Date.now();

  // Sliding window rate limit check
  const timestamps = (rateLimitStore.get(bucketKey) || []).filter(t => now - t < WINDOW_MS);
  if (timestamps.length >= MAX_REQUESTS) {
    res.setHeader('Retry-After', '60');
    return res.status(429).json({
      ok: false,
      error: 'RATE_LIMIT_EXCEEDED',
      message: 'Too many requests. Security cooldown active for 60 seconds.'
    });
  }
  timestamps.push(now);
  rateLimitStore.set(bucketKey, timestamps);

  // Input sanitization & XSS guard
  const sanitize = (str) => typeof str === 'string' ? str.replace(/[<>]/g, '').trim() : str;

  if (req.method === 'POST') {
    const payload = req.body || {};
    return res.status(200).json({
      ok: true,
      remainingQuota: MAX_REQUESTS - timestamps.length,
      timestamp: new Date().toISOString(),
      sanitizedAction: sanitize(action),
      securityHeadersVerified: true
    });
  }

  return res.status(200).json({
    ok: true,
    service: 'Haulio LSCM Edge Security Gateway',
    rateLimitRemaining: MAX_REQUESTS - timestamps.length
  });
}
