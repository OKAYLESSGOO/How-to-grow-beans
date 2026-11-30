const express = require('express');
const cookieParser = require('cookie-parser');
const { createProxyMiddleware } = require('http-proxy-middleware');

const app = express();
const PORT = process.env.PORT || 3000;

// Uses Render's Environment Variable if set, otherwise falls back to this string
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
    // Save the active target site in a cookie so relative assets (/style.css, /logo.png) work automatically
    res.cookie('proxy_target', target, { httpOnly: true, secure: true, sameSite: 'lax' });
    return res.redirect('/');
  }

  // If no target site is active yet, show the search bar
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

// 3. Reset Route (visit /reset to go back to the search bar)
app.get('/reset', (req, res) => {
  res.clearCookie('proxy_target');
  res.redirect('/');
});

// 4. Forward All Traffic to the Active Target
app.use('/', createProxyMiddleware({
  router: (req) => req.cookies.proxy_target,
  changeOrigin: true,
  followRedirects: true,
  onProxyRes: (proxyRes) => {
    // Remove headers that block pages from loading inside a proxy
    delete proxyRes.headers['content-security-policy'];
    delete proxyRes.headers['x-frame-options'];
  },
  onError: (err, req, res) => {
    res.status(500).send('Proxy Error: ' + err.message);
  }
}));

app.listen(PORT, () => {
  console.log(`Proxy server running on port ${PORT}`);
});
