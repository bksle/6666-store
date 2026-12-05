const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');

// Uploads directory for payment proof screenshots
const UPLOADS = path.join(__dirname, 'data', 'uploads');
if (!fs.existsSync(UPLOADS)) fs.mkdirSync(UPLOADS, { recursive: true });

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || require('crypto').randomBytes(32).toString('hex');

// ── Stripe (optional — only if keys are set) ──
let stripeLib = null;
if (process.env.STRIPE_SECRET_KEY) {
  try { stripeLib = require('stripe')(process.env.STRIPE_SECRET_KEY); }
  catch { console.warn('stripe package not installed — run: npm install stripe'); }
}

// ── Security ──
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'", "https://js.stripe.com"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "blob:", "https:", "http:", "https://*.stripe.com"],
      frameSrc: ["https://js.stripe.com"],
      connectSrc: ["'self'", "https://api.stripe.com", "https://generativelanguage.googleapis.com"]
    }
  },
  crossOriginEmbedderPolicy: false
}));
app.use(cors({ origin: true, credentials: true }));
app.use(express.json({ limit: '8mb' }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(UPLOADS));

// Rate limiters
app.use('/api', rateLimit({ windowMs: 60000, max: 120 }));
const loginLimiter = rateLimit({ windowMs: 15 * 60000, max: 8, message: { error: 'Too many attempts — wait 15 minutes' } });

// Admin auth middleware
function auth(req, res, next) {
  const token = req.cookies.token || (req.headers.authorization || '').replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (!decoded.admin) return res.status(403).json({ error: 'Admin access required' });
    req.admin = decoded; next();
  } catch { res.status(401).json({ error: 'Session expired' }); }
}

// Customer auth middleware
function customerAuth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  if (!token) return res.status(401).json({ error: 'Login required' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    if (!decoded.userId) return res.status(401).json({ error: 'Invalid token' });
    req.user = decoded; next();
  } catch { res.status(401).json({ error: 'Session expired' }); }
}

// ── Public API ──
app.get('/api/products', (_, res) => res.json(db.getProducts()));
app.get('/api/settings/payment', (_, res) => res.json(db.getPaymentSettings()));

app.post('/api/orders', (req, res) => {
  const { items, total, paymentMethod, customerNote, senderName, senderAddress, proofImage, customerEmail } = req.body;
  if (!items?.length || !total || !paymentMethod) return res.status(400).json({ error: 'Missing fields' });
  if (typeof total !== 'number' || total <= 0) return res.status(400).json({ error: 'Invalid total' });
  // Link order to logged-in customer if token present
  let userId = null;
  const authHeader = req.headers.authorization;
  if (authHeader) { try { const d = jwt.verify(authHeader.replace('Bearer ', ''), JWT_SECRET); if (d.userId) userId = d.userId; } catch {} }
  res.json(db.createOrder({ items, total, paymentMethod, customerNote: String(customerNote || '').slice(0, 500), senderName: String(senderName || '').slice(0, 200), senderAddress: String(senderAddress || '').slice(0, 200), proofImage: String(proofImage || '').slice(0, 100), userId, customerEmail: String(customerEmail || '').slice(0, 200) }));
});

// ── Admin Auth ──
app.post('/api/admin/login', loginLimiter, (req, res) => {
  const { password } = req.body;
  if (!password) return res.status(400).json({ error: 'Password required' });
  const stored = db.getSetting('admin_password');
  if (!stored || !bcrypt.compareSync(String(password), stored)) return res.status(401).json({ error: 'Wrong password' });
  const token = jwt.sign({ admin: true }, JWT_SECRET, { expiresIn: '24h' });
  res.cookie('token', token, { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', maxAge: 86400000 });
  res.json({ ok: true, token });
});
app.post('/api/admin/logout', (_, res) => { res.clearCookie('token'); res.json({ ok: true }); });
app.get('/api/admin/check', auth, (_, res) => res.json({ ok: true }));

// ── Admin Products ──
app.post('/api/admin/products', auth, (req, res) => {
  const { name, price, description, category, image, gradient, variants } = req.body;
  if (!name?.trim() || price == null || isNaN(price)) return res.status(400).json({ error: 'Valid name and price required' });
  const cleanVariants = Array.isArray(variants) ? variants.filter(v => v && v.label && v.price != null).map(v => ({ label: String(v.label).trim().slice(0, 100), price: +v.price })) : [];
  res.json(db.addProduct({ name: name.trim(), price: +price, description: (description || '').trim(), category: (category || 'General').trim(), image: (image || '').trim(), gradient, variants: cleanVariants }));
});
app.put('/api/admin/products/:id', auth, (req, res) => {
  const { name, price, description, category, image, gradient, variants } = req.body;
  if (!name?.trim() || price == null) return res.status(400).json({ error: 'Valid name and price required' });
  const cleanVariants = Array.isArray(variants) ? variants.filter(v => v && v.label && v.price != null).map(v => ({ label: String(v.label).trim().slice(0, 100), price: +v.price })) : [];
  db.updateProduct(req.params.id, { name: name.trim(), price: +price, description: (description || '').trim(), category: (category || 'General').trim(), image: (image || '').trim(), gradient, variants: cleanVariants });
  res.json({ ok: true });
});
app.delete('/api/admin/products/:id', auth, (req, res) => { db.deleteProduct(req.params.id); res.json({ ok: true }); });

// ── Admin Orders ──
app.get('/api/admin/orders', auth, (_, res) => res.json(db.getOrders()));
app.put('/api/admin/orders/:id', auth, (req, res) => {
  const { status } = req.body;
  if (!['pending','confirmed','shipped','completed','cancelled'].includes(status)) return res.status(400).json({ error: 'Invalid status' });
  db.updateOrderStatus(req.params.id, status);
  res.json({ ok: true });
});

// ── Admin Settings ──
app.get('/api/admin/settings', auth, (_, res) => res.json(db.getAllSettings()));
app.put('/api/admin/settings', auth, (req, res) => {
  const allowed = ['usdt','ltc','bank_name','account_name','iban','swift','store_name','store_tagline','categories','after_purchase_msg','after_purchase_msg_ar'];
  for (const [k, v] of Object.entries(req.body)) {
    if (allowed.includes(k)) db.setSetting(k, String(v).trim().slice(0, 1000));
  }
  res.json({ ok: true });
});
app.put('/api/admin/password', auth, (req, res) => {
  const { current, next } = req.body;
  if (!current || !next || next.length < 4) return res.status(400).json({ error: 'Password must be 4+ characters' });
  const stored = db.getSetting('admin_password');
  if (!bcrypt.compareSync(String(current), stored)) return res.status(401).json({ error: 'Wrong current password' });
  db.setSetting('admin_password', bcrypt.hashSync(String(next), 10));
  res.json({ ok: true });
});

// ── Stats ──
app.get('/api/admin/stats', auth, (_, res) => res.json(db.getStats()));

// ── Customer Auth ──
const customerLimiter = rateLimit({ windowMs: 15 * 60000, max: 10, message: { error: 'Too many attempts — wait 15 minutes' } });

app.post('/api/register', customerLimiter, (req, res) => {
  const { email, password, name, phone } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  if (password.length < 4) return res.status(400).json({ error: 'Password must be 4+ characters' });
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: 'Invalid email' });
  if (db.getUserByEmail(email)) return res.status(400).json({ error: 'Email already registered' });
  const hashed = bcrypt.hashSync(String(password), 10);
  const user = db.createUser({ email, password: hashed, name: (name || '').trim().slice(0, 100), phone: (phone || '').trim().slice(0, 20) });
  const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ ok: true, token, user: { id: user.id, email: user.email, name: '', phone: '' } });
});

app.post('/api/customer/login', customerLimiter, (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  const user = db.getUserByEmail(email);
  if (!user || !bcrypt.compareSync(String(password), user.password)) return res.status(401).json({ error: 'Invalid email or password' });
  const token = jwt.sign({ userId: user.id, email: user.email }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ ok: true, token, user: { id: user.id, email: user.email, name: user.name || '', phone: user.phone || '' } });
});

app.get('/api/account', customerAuth, (req, res) => {
  const user = db.getUser(req.user.userId);
  if (!user) return res.status(404).json({ error: 'Account not found' });
  res.json({ id: user.id, email: user.email, name: user.name || '', phone: user.phone || '', created_at: user.created_at });
});

app.put('/api/account', customerAuth, (req, res) => {
  const { name, phone } = req.body;
  const updated = db.updateUser(req.user.userId, { name: (name || '').trim().slice(0, 100), phone: (phone || '').trim().slice(0, 20) });
  if (!updated) return res.status(404).json({ error: 'Account not found' });
  res.json(updated);
});

app.get('/api/account/orders', customerAuth, (req, res) => {
  res.json(db.getOrdersByUser(req.user.userId));
});

// ── Stripe (Apple Pay / Google Pay / Card) ──
app.get('/api/stripe-key', (_, res) => {
  res.json({ key: process.env.STRIPE_PUBLISHABLE_KEY || '' });
});
app.post('/api/create-payment-intent', async (req, res) => {
  if (!stripeLib) return res.status(400).json({ error: 'Stripe not configured' });
  const { amount } = req.body;
  if (!amount || amount <= 0) return res.status(400).json({ error: 'Invalid amount' });
  try {
    const intent = await stripeLib.paymentIntents.create({
      amount: Math.round(amount * 100),
      currency: 'usd',
      automatic_payment_methods: { enabled: true }
    });
    res.json({ clientSecret: intent.client_secret });
  } catch (err) { res.status(400).json({ error: 'Payment failed' }); }
});

// ── Proof Image Upload ──
app.post('/api/upload-proof', rateLimit({ windowMs: 60000, max: 10 }), (req, res) => {
  const { image } = req.body;
  if (!image || typeof image !== 'string') return res.status(400).json({ error: 'Image required' });
  const match = image.match(/^data:image\/(png|jpe?g|webp|gif);base64,(.+)$/);
  if (!match) return res.status(400).json({ error: 'Invalid image format' });
  const ext = match[1] === 'jpeg' ? 'jpg' : match[1];
  const buf = Buffer.from(match[2], 'base64');
  if (buf.length > 5 * 1024 * 1024) return res.status(400).json({ error: 'Image too large (max 5MB)' });
  const filename = Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8) + '.' + ext;
  try {
    fs.writeFileSync(path.join(UPLOADS, filename), buf);
    res.json({ filename });
  } catch (err) { console.error('Upload error:', err); res.status(500).json({ error: 'Upload failed' }); }
});

// ── AI Chat (Gemini with smart fallback) ──
const GEMINI_KEY = process.env.GEMINI_API_KEY || '';

function buildFallbackReply(msg, prods) {
  const low = msg.toLowerCase();
  const isAr = /[؀-ۿ]/.test(msg);
  const matchedProducts = prods.filter(p => low.includes(p.name.toLowerCase()) || low.includes(p.category.toLowerCase()));
  if (low.includes('price') || low.includes('cost') || low.includes('سعر') || low.includes('كم')) {
    if (matchedProducts.length) {
      const p = matchedProducts[0];
      const vars = (p.variants || []).length ? '\n' + p.variants.map(v => `  • ${v.label}: ${v.price} SAR`).join('\n') : '';
      return isAr ? `${p.name} بسعر ${p.price} ريال${vars}` : `${p.name} is ${p.price} SAR${vars}`;
    }
    const list = prods.slice(0, 5).map(p => `• ${p.name} — ${p.price} SAR`).join('\n');
    return isAr ? `أسعار منتجاتنا:\n${list}` : `Our prices:\n${list}`;
  }
  if (low.includes('product') || low.includes('منتج') || low.includes('what do you sell') || low.includes('ايش عندكم') || low.includes('وش عندكم')) {
    const list = prods.map(p => `• ${p.name} (${p.price} SAR) — ${p.description}`).join('\n');
    return isAr ? `منتجاتنا:\n${list}` : `Our products:\n${list}`;
  }
  if (low.includes('ship') || low.includes('deliver') || low.includes('شحن') || low.includes('توصيل')) {
    return isAr ? 'المنتجات الرقمية توصل فوراً. المنتجات المادية تُشحن خلال 24 ساعة.' : 'Digital products deliver instantly. Physical items ship within 24 hours.';
  }
  if (low.includes('pay') || low.includes('دفع') || low.includes('payment')) {
    return isAr ? 'نقبل Apple Pay، فيزا، مدى، عملات رقمية (USDT/LTC)، وتحويل بنكي.' : 'We accept Apple Pay, Visa, mada, crypto (USDT/LTC), and bank transfer.';
  }
  if (low.includes('refund') || low.includes('return') || low.includes('استرجاع') || low.includes('استرداد')) {
    return isAr ? 'نوفر ضمان استرداد كامل خلال 7 أيام إذا لم يطابق المنتج الوصف.' : 'Full refund within 7 days if the product doesn\'t match the description.';
  }
  if (low.includes('hello') || low.includes('hi') || low.includes('مرحبا') || low.includes('هلا') || low.includes('السلام')) {
    return isAr ? 'مرحباً! كيف أقدر أساعدك اليوم؟ اسألني عن منتجاتنا أو الأسعار أو الشحن.' : 'Hello! How can I help you today? Ask me about our products, pricing, or shipping.';
  }
  return isAr ? 'مرحباً! أقدر أساعدك بمعلومات عن المنتجات والأسعار والشحن والدفع. وش تبي تعرف؟' : 'Hi! I can help with products, pricing, shipping, and payments. What would you like to know?';
}

app.post('/api/chat', rateLimit({ windowMs: 60000, max: 15 }), async (req, res) => {
  const { message } = req.body;
  if (!message || typeof message !== 'string') return res.status(400).json({ error: 'Message required' });
  const prods = db.getProducts();

  // Try Gemini first if key exists
  if (GEMINI_KEY) {
    try {
      const prodList = prods.map(p => {
        const vars = (p.variants || []).length ? ' [Options: ' + p.variants.map(v => `${v.label}: ${v.price} SAR`).join(', ') + ']' : '';
        return `- ${p.name}: ${p.price} SAR (${p.category}) — ${p.description}${vars}`;
      }).join('\n');
      const systemPrompt = `You are the customer support assistant for "6666", a premium online store. All prices are in Saudi Riyal (SAR). Be helpful, friendly, and concise. Answer in the same language the customer writes in (Arabic or English). Here are the current products:\n${prodList}\n\nStore info: We accept Apple Pay, Visa, mada, USDT, LTC, and bank transfer. For crypto payments, customers convert their SAR total to USD (1 USD = 3.75 SAR). Digital products deliver instantly. Physical items ship within 24 hours. 7-day refund guarantee. If asked about something outside the store, politely redirect to shopping.`;
      const resp = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/gemini-2.0-flash:generateContent?key=${GEMINI_KEY}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          system_instruction: { parts: [{ text: systemPrompt }] },
          contents: [{ parts: [{ text: message.slice(0, 500) }] }],
          generationConfig: { maxOutputTokens: 300, temperature: 0.7 }
        })
      });
      if (resp.ok) {
        const data = await resp.json();
        const reply = data?.candidates?.[0]?.content?.parts?.[0]?.text;
        if (reply) return res.json({ reply });
      }
    } catch (err) { console.error('Gemini error, falling back:', err.message); }
  }

  // Smart fallback — always works, no API key needed
  res.json({ reply: buildFallbackReply(message, prods) });
});

// SPA fallback — no admin route on public site
app.get('*', (_, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

// Error handler — no stack traces leaked
app.use((err, _req, res, _next) => { console.error(err); res.status(500).json({ error: 'Server error' }); });

app.listen(PORT, () => console.log(`6666 store live on port ${PORT}`));