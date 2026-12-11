const { createHash, createHmac, randomBytes, timingSafeEqual } = require('node:crypto');
const { linkSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } = require('node:fs');
const { access, readFile } = require('node:fs/promises');
const { createServer } = require('node:http');
const { homedir } = require('node:os');
const { join, resolve } = require('node:path');

const port = Number(process.env.PORT ?? process.env.DMED_PORT ?? 8765);
const railwayDomain = process.env.RAILWAY_PUBLIC_DOMAIN;
const configuredOrigin = process.env.DMED_PUBLIC_ORIGIN ?? (railwayDomain && `https://${railwayDomain}`);
const publicUrl = configuredOrigin ? new URL(configuredOrigin) : null;
if (publicUrl && (publicUrl.protocol !== 'https:' || configuredOrigin.replace(/\/$/, '') !== publicUrl.origin)) {
  throw new Error('DMED_PUBLIC_ORIGIN must be an HTTPS origin without a path');
}

const hosted = Boolean(process.env.PORT || process.env.RAILWAY_ENVIRONMENT_ID || publicUrl);
const bindAddress = hosted ? '0.0.0.0' : '127.0.0.1';
const localPin = () => readFileSync(join(__dirname, '.dmed-pin'), 'utf8').trim();
const configuredPin = process.env.DMED_PIN?.trim() ?? (hosted ? '' : localPin());
const expectedPin = /^[0-9]{4}$/.test(configuredPin) ? configuredPin : null;
if (!expectedPin) console.error('DMED_PIN must contain exactly four digits before the document can be unlocked');

const cookieName = 'dmed_document_access';
const cookieLifetime = 365 * 24 * 60 * 60;
const attemptWindow = 60_000;
const attemptsAllowed = 5;
const origins = new Map([
  [`127.0.0.1:${port}`, `http://127.0.0.1:${port}`],
  [`localhost:${port}`, `http://localhost:${port}`],
]);
if (publicUrl) origins.set(publicUrl.host, publicUrl.origin);

const configuredDocumentDir = process.env.DMED_DOCUMENT_DIR ?? process.env.RAILWAY_VOLUME_MOUNT_PATH;
const documentDir = resolve(configuredDocumentDir ?? join(__dirname, 'output', 'pdf'));
const pdfPath = join(documentDir, 'DMED - one page A4.pdf');
const pagePreview = join(documentDir, 'dmed-page.png');

// Only the assets listed here have public URLs. The PDFs and signing key are private.
const publicAssets = new Map([
  ['/styles.css', 'text/css; charset=utf-8'],
  ['/pin.js', 'text/javascript; charset=utf-8'],
  ['/assets/dmed-logo.png', 'image/png'],
  ['/assets/dmed-wordmark.png', 'image/png'],
  ['/assets/pin-guide.png', 'image/png'],
]);

function loadSigningKey() {
  const stateDir = configuredDocumentDir
    ? join(documentDir, '.dmed-state')
    : join(process.env.LOCALAPPDATA ?? homedir(), 'DMED El-Docs');
  const workspaceId = createHash('sha256').update(__dirname).digest('hex').slice(0, 20);
  const path = join(stateDir, `${workspaceId}.key`);
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });

  try {
    return readFileSync(path);
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }

  // Publish a complete key once so browser access survives server restarts.
  const temporaryPath = `${path}.${randomBytes(8).toString('hex')}.tmp`;
  writeFileSync(temporaryPath, randomBytes(32), { flag: 'wx', mode: 0o600 });
  try {
    linkSync(temporaryPath, path);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  } finally {
    unlinkSync(temporaryPath);
  }
  return readFileSync(path);
}

const signingKey = expectedPin ? loadSigningKey() : null;
if (signingKey && signingKey.length !== 32) throw new Error('Invalid DMED browser-session key');

function signature(expiresAt) {
  return createHmac('sha256', signingKey)
    .update(`dmed-document:${expectedPin}:${expiresAt}`)
    .digest('base64url');
}

function rememberBrowser(response, origin) {
  const expiresAt = Math.floor(Date.now() / 1000) + cookieLifetime;
  const secure = origin.startsWith('https:') ? '; Secure' : '';
  response.setHeader('Set-Cookie', `${cookieName}=${expiresAt}.${signature(expiresAt)}; Path=/; Max-Age=${cookieLifetime}; HttpOnly; SameSite=Lax${secure}`);
}

function hasAccess(request) {
  if (!signingKey) return false;
  const prefix = `${cookieName}=`;
  const token = request.headers.cookie?.split(';').map((part) => part.trim())
    .find((part) => part.startsWith(prefix))?.slice(prefix.length);
  const match = token?.match(/^(\d{10})\.([A-Za-z0-9_-]{43})$/);
  if (!match) return false;

  const [, expiresAt, proof] = match;
  return Number(expiresAt) > Math.floor(Date.now() / 1000)
    && timingSafeEqual(Buffer.from(proof), Buffer.from(signature(expiresAt)));
}

function redirect(response, target) {
  response.writeHead(303, { Location: target }).end();
}

async function sendFile(response, filename, contentType, headOnly) {
  const content = await readFile(filename);
  response.writeHead(200, { 'Content-Type': contentType, 'Content-Length': content.length });
  response.end(headOnly ? undefined : content);
}

let attemptCount = 0;
let attemptWindowEndsAt = 0;

async function unlock(request, response, origin) {
  if ((request.headers.origin && request.headers.origin !== origin)
      || request.headers['sec-fetch-site'] === 'cross-site') {
    return response.writeHead(403).end();
  }
  if (!expectedPin) {
    return response.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' })
      .end('Доступ к документу пока не настроен.');
  }
  if (request.headers['content-type']?.split(';')[0] !== 'application/x-www-form-urlencoded') {
    return response.writeHead(415).end();
  }

  let length = 0;
  const chunks = [];
  for await (const chunk of request) {
    length += chunk.length;
    if (length > 256) return response.writeHead(413).end();
    chunks.push(chunk);
  }

  const now = Date.now();
  if (now >= attemptWindowEndsAt) {
    attemptCount = 0;
    attemptWindowEndsAt = now + attemptWindow;
  }
  if (attemptCount >= attemptsAllowed) return redirect(response, '/?pin=wait');

  const digits = new URLSearchParams(Buffer.concat(chunks).toString('utf8')).getAll('digit');
  const valid = digits.length === 4 && digits.every((digit) => /^[0-9]$/.test(digit));
  if (!valid || !timingSafeEqual(Buffer.from(digits.join('')), Buffer.from(expectedPin))) {
    attemptCount++;
    return redirect(response, '/?pin=wrong');
  }

  attemptCount = 0;
  rememberBrowser(response, origin);
  redirect(response, '/document');
}

async function handleRequest(request, response) {
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  const origin = origins.get(request.headers.host);
  if (!origin) return response.writeHead(400).end();

  const { pathname } = new URL(request.url, 'http://127.0.0.1');
  if (pathname === '/unlock' && request.method === 'POST') return unlock(request, response, origin);

  const headOnly = request.method === 'HEAD';
  if (request.method !== 'GET' && !headOnly) return response.writeHead(405).end();

  if (pathname === '/' || pathname === '/index.html') {
    if (hasAccess(request)) return redirect(response, '/document');
    return sendFile(response, join(__dirname, 'index.html'), 'text/html; charset=utf-8', headOnly);
  }

  if (pathname === '/document' || pathname === '/document.pdf' || pathname === '/document-page.png') {
    if (!hasAccess(request)) return redirect(response, '/');
    try {
      if (pathname === '/document') {
        await Promise.all([access(pdfPath), access(pagePreview)]);
        rememberBrowser(response, origin);
        return await sendFile(response, join(__dirname, 'document.html'), 'text/html; charset=utf-8', headOnly);
      }
      if (pathname === '/document-page.png') return await sendFile(response, pagePreview, 'image/png', headOnly);
      response.setHeader('Content-Disposition', 'attachment; filename="DMED-one-page.pdf"');
      return await sendFile(response, pdfPath, 'application/pdf', headOnly);
    } catch (error) {
      if (!['ENOENT', 'EACCES'].includes(error.code)) throw error;
      console.error(`DMED document unavailable: ${error.message}`);
      response.removeHeader('Content-Disposition');
      return response.writeHead(503, { 'Content-Type': 'text/plain; charset=utf-8' })
        .end(headOnly ? undefined : 'Документ пока недоступен.');
    }
  }

  const assetType = publicAssets.get(pathname);
  if (assetType) return sendFile(response, join(__dirname, pathname.slice(1)), assetType, headOnly);
  return response.writeHead(404).end();
}

const server = createServer((request, response) => {
  handleRequest(request, response).catch((error) => {
    console.error(error.message);
    if (!response.headersSent) response.writeHead(500).end();
    else response.destroy();
  });
});

server.listen(port, bindAddress, () => {
  console.log(`DMED El-Docs listening on ${bindAddress}:${port}`);
});
