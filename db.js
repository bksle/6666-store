const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');

const DATA = path.join(__dirname, 'data');
if (!fs.existsSync(DATA)) fs.mkdirSync(DATA, { recursive: true });

function file(name) { return path.join(DATA, name + '.json'); }

function read(name, fallback) {
  try { return JSON.parse(fs.readFileSync(file(name), 'utf8')); }
  catch { return fallback; }
}

function write(name, data) {
  const tmp = file(name) + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2), 'utf8');
  fs.renameSync(tmp, file(name)); // atomic on same filesystem
}

// ── Seed defaults ──
if (!fs.existsSync(file('products'))) {
  write('products', [
    { id: 1, name: 'Obsidian Chronograph', price: 1120, description: 'Precision timepiece — matte black ceramic case, sapphire crystal display, Japanese movement.', category: 'Accessories', image: '', gradient: 'linear-gradient(135deg,#1a1a2e,#16213e 50%,#0f3460)', active: true },
    { id: 2, name: 'Noir Eau de Parfum', price: 335, description: 'Dark amber, smoky vetiver, black orchid. Handcrafted in Grasse. 50ml.', category: 'Fragrances', image: '', gradient: 'linear-gradient(135deg,#2d1b3d,#1a0e2e 50%,#3d1c54)', active: true },
    { id: 3, name: 'Shadow Tech Hoodie', price: 560, description: 'Heavyweight 400gsm cotton, hidden zip pocket, reflective back print.', category: 'Apparel', image: '', gradient: 'linear-gradient(135deg,#1a2318,#0d1a0d 50%,#1e3320)', active: true },
    { id: 4, name: 'Midnight Cardholder', price: 485, description: 'Full-grain Italian leather, six slots, RFID blocking layer.', category: 'Accessories', image: '', gradient: 'linear-gradient(135deg,#2e1a1a,#3d1616 50%,#1a0a0a)', active: true },
    { id: 5, name: 'Dark Roast Reserve', price: 170, description: 'Single-origin Ethiopian Yirgacheffe. Cocoa, spice, smoke. 250g whole bean.', category: 'Lifestyle', image: '', gradient: 'linear-gradient(135deg,#2c1810,#1a0f0a 50%,#3d2817)', active: true },
    { id: 6, name: 'Phantom Polarized', price: 745, description: 'Titanium frame, anti-reflective CR-39 lenses, leather hard case.', category: 'Accessories', image: '', gradient: 'linear-gradient(135deg,#1a1a1f,#2a2a30 30%,#1a1a1f)', active: true },
  ]);
}

if (!fs.existsSync(file('orders'))) write('orders', []);

if (!fs.existsSync(file('settings'))) {
  write('settings', {
    admin_password: bcrypt.hashSync('6666', 10),
    usdt: '', ltc: '',
    bank_name: '', account_name: '', iban: '', swift: '',
    store_name: '6666', store_tagline: 'Exclusive Collection'
  });
}

if (!fs.existsSync(file('users'))) write('users', []);

// ── Helpers ──
let _nextId = null;
function nextId() {
  const products = read('products', []);
  if (_nextId === null) _nextId = products.reduce((m, p) => Math.max(m, p.id || 0), 0);
  return ++_nextId;
}

module.exports = {
  // Products
  getProducts() {
    return read('products', []).filter(p => p.active !== false);
  },
  addProduct({ name, price, description, category, image, gradient, variants }) {
    const products = read('products', []);
    const p = { id: nextId(), name, price, description: description || '', category: category || 'General', image: image || '', gradient: gradient || 'linear-gradient(135deg,#1a1a2e,#16213e 50%,#0f3460)', variants: variants || [], active: true, created_at: new Date().toISOString() };
    products.push(p);
    write('products', products);
    return { id: p.id };
  },
  updateProduct(id, fields) {
    const products = read('products', []);
    const idx = products.findIndex(p => p.id === +id);
    if (idx === -1) return;
    Object.assign(products[idx], { name: fields.name, price: fields.price, description: fields.description, category: fields.category, image: fields.image, gradient: fields.gradient, variants: fields.variants || products[idx].variants || [] });
    write('products', products);
  },
  deleteProduct(id) {
    let products = read('products', []);
    products = products.filter(p => p.id !== +id);
    write('products', products);
  },

  // Orders
  getOrders() {
    return read('orders', []).sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
  },
  createOrder({ items, total, paymentMethod, customerNote, senderName, senderAddress, proofImage, userId, customerEmail }) {
    const orders = read('orders', []);
    const orderNumber = 'ORD-' + Date.now().toString(36).toUpperCase();
    const order = { id: orders.length + 1, order_number: orderNumber, items: JSON.stringify(items), total, payment_method: paymentMethod, customer_note: customerNote || '', sender_name: senderName || '', sender_address: senderAddress || '', proof_image: proofImage || '', user_id: userId || null, customer_email: customerEmail || '', status: 'pending', created_at: new Date().toISOString() };
    orders.push(order);
    write('orders', orders);
    return { orderNumber };
  },
  updateOrderStatus(id, status) {
    const orders = read('orders', []);
    const o = orders.find(x => x.id === +id);
    if (o) { o.status = status; write('orders', orders); }
  },

  // Settings
  getSetting(key) {
    const s = read('settings', {});
    return s[key] || null;
  },
  setSetting(key, value) {
    const s = read('settings', {});
    s[key] = value;
    write('settings', s);
  },
  getAllSettings() {
    const s = read('settings', {});
    const out = Object.assign({}, s);
    delete out.admin_password;
    return out;
  },
  getPaymentSettings() {
    const s = read('settings', {});
    return { usdt: s.usdt || '', ltc: s.ltc || '', bank_name: s.bank_name || '', account_name: s.account_name || '', iban: s.iban || '', swift: s.swift || '', after_purchase_msg: s.after_purchase_msg || '', after_purchase_msg_ar: s.after_purchase_msg_ar || '' };
  },
  getStats() {
    const products = read('products', []).filter(p => p.active !== false);
    const orders = read('orders', []);
    return {
      totalProducts: products.length,
      totalOrders: orders.length,
      pendingOrders: orders.filter(o => o.status === 'pending').length,
      totalRevenue: orders.reduce((s, o) => s + (o.total || 0), 0)
    };
  },

  // Users
  getUserByEmail(email) {
    return read('users', []).find(u => u.email === email.toLowerCase()) || null;
  },
  getUser(id) {
    return read('users', []).find(u => u.id === +id) || null;
  },
  createUser({ email, password, name, phone }) {
    const users = read('users', []);
    const id = users.reduce((m, u) => Math.max(m, u.id || 0), 0) + 1;
    const user = { id, email: email.toLowerCase(), password, name: name || '', phone: phone || '', created_at: new Date().toISOString() };
    users.push(user);
    write('users', users);
    return { id: user.id, email: user.email };
  },
  updateUser(id, fields) {
    const users = read('users', []);
    const u = users.find(x => x.id === +id);
    if (!u) return null;
    if (fields.name !== undefined) u.name = fields.name;
    if (fields.phone !== undefined) u.phone = fields.phone;
    write('users', users);
    return { id: u.id, email: u.email, name: u.name, phone: u.phone };
  },
  getOrdersByUser(userId) {
    return read('orders', []).filter(o => o.user_id === +userId).sort((a, b) => (b.created_at || '').localeCompare(a.created_at || ''));
  }
};