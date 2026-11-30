const express = require('express');
const cookieParser = require('cookie-parser');
const { createProxyMiddleware } = require('http-proxy-middleware');

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET_KEY = process.env.SECRET_KEY || 'my-secret-pass';

app.use(cookieParser());

// 1. Authentication Check
app.use((req, res, next) => {
  const keyParam = req.query.key;
  const cookieKey = req.cookies.proxy_auth;

  if (keyParam === SECRET_KEY) {
    res.cookie('proxy_auth', SECRET_KEY, { httpOnly: true, secure: true, sameSite: 'lax' });
    return next();
  }

  if (cookieKey === SECRET_KEY) {
    return next();
  }

  res.status(401).send('Unauthorized. Add ?key=YOUR_SECRET_KEY to the URL.');
});

// 2. Landing Page & Target URL Storage
app.get('/', (req, res, next) => {
  let target = req.query.url;

  if (target) {
    if (!target.startsWith('http://') && !target.startsWith('https://')) {
      target = 'https://' + target;
    }
    res.cookie('proxy_target', target, { httpOnly: true, secure: true, sameSite: 'lax' });
    return res.redirect('/');
  }

  if (!req.cookies.proxy_target) {
    return res.send(`
      <html><body style="font-family:sans-serif;padding:2rem;">
        <h2>Render Web Proxy</h2>
        <form method="GET" action="/">
          <input type="text" name="url" placeholder="https://example.com" style="width:300px;padding:8px;" required />
          <button type="submit" style="padding:8px 16px;">Go</button>
        </form>
      </body></html>
    `);
  }

  next();
});

// 3. Reset Route
app.get('/reset', (req, res) => {
  res.clearCookie('proxy_target');
  res.redirect('/');
});

// 4. Forward All Traffic to the Active Target
app.use('/', createProxyMiddleware({
  router: (req) => req.cookies.proxy_target,
  changeOrigin: true,
  followRedirects: false, // Prevents ERR_HTTP_HEADERS_SENT crash on Node 24
  onProxyReq: (proxyReq, req) => {
    proxyReq.removeHeader('x-forwarded-for');
    proxyReq.removeHeader('x-forwarded-host');
    proxyReq.removeHeader('x-forwarded-proto');
    proxyReq.removeHeader('via');

    if (req.headers.cookie) {
      const cleanedCookies = req.headers.cookie
        .split(';')
        .filter(c => !c.trim().startsWith('proxy_auth=') && !c.trim().startsWith('proxy_target='))
        .join(';');
      if (cleanedCookies) {
        proxyReq.setHeader('cookie', cleanedCookies);
      } else {
        proxyReq.removeHeader('cookie');
      }
    }
  },
  onProxyRes: (proxyRes, req, res) => {
    delete proxyRes.headers['content-security-policy'];
    delete proxyRes.headers['x-frame-options'];

    // If the target site issues a redirect, update our target cookie safely
    if (proxyRes.headers['location']) {
      try {
        const currentTarget = req.cookies.proxy_target;
        const nextUrl = new URL(proxyRes.headers['location'], currentTarget);
        res.cookie('proxy_target', nextUrl.origin, { httpOnly: true, secure: true, sameSite: 'lax' });
        proxyRes.headers['location'] = nextUrl.pathname + nextUrl.search;
      } catch (e) {
        // Ignore malformed redirect URLs
      }
    }
  },
  onError: (err, req, res) => {
    // Only send an error response if headers haven't already been sent
    if (!res.headersSent) {
      res.status(500).send('Proxy Error: ' + err.message);
    }
  }
}));

app.listen(PORT, '0.0.0.0', () => {
  console.log(`Proxy server running on port ${PORT}`);
});
