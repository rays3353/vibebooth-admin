// Gerbang akses VibeBooth (Vercel Routing Middleware, HTTP Basic Auth).
// Semua halaman terkunci kecuali /c.html (halaman publik untuk pelanggan: unduh foto dan nomor antrean lewat QR).
// Atur di Vercel > Project > Settings > Environment Variables: BASIC_USER dan BASIC_PASS, lalu Redeploy.
import { next } from '@vercel/functions';
import { createHash, timingSafeEqual } from 'node:crypto';

export const config = { matcher: ['/((?!c\\.html).*)'] };

const digest = (s) => createHash('sha256').update(String(s)).digest();
const same = (a, b) => timingSafeEqual(digest(a), digest(b));

export default function middleware(request) {
  const user = process.env.BASIC_USER;
  const pass = process.env.BASIC_PASS;
  // Gagal tertutup: jika belum disetel, semua akses ditolak.
  if (!user || !pass) return new Response('Akses belum dikonfigurasi.', { status: 503 });

  const [scheme, token] = (request.headers.get('authorization') || '').split(' ');
  if (scheme === 'Basic' && token) {
    const decoded = Buffer.from(token, 'base64').toString('utf8');
    const i = decoded.indexOf(':');
    if (i > -1 && same(decoded.slice(0, i), user) && same(decoded.slice(i + 1), pass)) return next();
  }
  return new Response('Akses ditolak.', {
    status: 401,
    headers: { 'WWW-Authenticate': 'Basic realm="VibeBooth", charset="UTF-8"', 'Cache-Control': 'no-store' },
  });
}
