import handler from './api/[...route].js';

function createNodeResponse() {
  let statusCode = 200;
  const headers = new Headers();
  return {
    status(code) { statusCode = code; return this; },
    setHeader(name, value) { headers.set(name, String(value)); return this; },
    json(data) {
      if (!headers.has('Content-Type')) headers.set('Content-Type', 'application/json; charset=utf-8');
      this.jsonResult = new Response(JSON.stringify(data), { status: statusCode, headers });
      return this.jsonResult;
    }
  };
}

async function handleApi(request) {
  const url = new URL(request.url);
  let body;
  if (!['GET', 'HEAD'].includes(request.method)) {
    const raw = await request.text();
    if (raw.length > 1_000_000) return Response.json({ error: 'حجم اطلاعات ارسالی بیش از حد مجاز است.' }, { status: 413 });
    if (raw) {
      try { body = JSON.parse(raw); }
      catch { return Response.json({ error: 'ساختار اطلاعات ارسالی معتبر نیست.' }, { status: 400 }); }
    }
  }
  const req = {
    method: request.method,
    url: request.url,
    headers: Object.fromEntries(request.headers.entries()),
    body,
    query: Object.fromEntries(url.searchParams.entries())
  };
  const res = createNodeResponse();
  await handler(req, res);
  return res.jsonResult || new Response(null, { status: 500 });
}

export default {
  async fetch(request, env) {
    const path = new URL(request.url).pathname;
    if (path === '/api' || path.startsWith('/api/')) return handleApi(request);
    return env.ASSETS.fetch(request);
  }
};
