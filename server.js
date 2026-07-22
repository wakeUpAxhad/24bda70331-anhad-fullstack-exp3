const express = require('express');
const jwt = require('jsonwebtoken');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 8083;
const JWT_SECRET = process.env.JWT_SECRET || 'unit-1-experiment-3-demo-secret';

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Demo credentials only: password is "password123" for every account.
const users = [
  { id: 'u-1', name: 'Aarav Mehta', email: 'admin@secureflow.dev', password: 'password123', role: 'admin' },
  { id: 'u-2', name: 'Maya Patel', email: 'editor@secureflow.dev', password: 'password123', role: 'editor' },
  { id: 'u-3', name: 'Rohan Shah', email: 'viewer@secureflow.dev', password: 'password123', role: 'viewer' }
];

const permissions = {
  admin: ['dashboard:read', 'reports:read', 'users:read', 'users:write', 'settings:write'],
  editor: ['dashboard:read', 'reports:read'],
  viewer: ['dashboard:read']
};

function publicUser(user) {
  return { id: user.id, name: user.name, email: user.email, role: user.role, permissions: permissions[user.role] };
}

function authenticate(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer\s+/i, '');
  if (!token) return res.status(401).json({ error: 'Authentication token is required.' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { return res.status(401).json({ error: 'Your session has expired. Please sign in again.' }); }
}

function allow(...roles) {
  return (req, res, next) => roles.includes(req.user.role)
    ? next()
    : res.status(403).json({ error: 'You do not have permission to access this resource.' });
}

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body || {};
  const user = users.find((candidate) => candidate.email === String(email).toLowerCase() && candidate.password === password);
  if (!user) return res.status(401).json({ error: 'Invalid email or password.' });
  const payload = publicUser(user);
  const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '2h' });
  res.json({ token, user: payload, expiresIn: '2 hours' });
});

app.get('/api/auth/me', authenticate, (req, res) => res.json(req.user));
app.get('/api/dashboard', authenticate, allow('admin', 'editor', 'viewer'), (req, res) => res.json({
  welcome: `Welcome back, ${req.user.name.split(' ')[0]}`,
  stats: [{ label: 'Active sessions', value: '1,248', trend: '+8.4%' }, { label: 'Protected routes', value: '12', trend: 'secured' }, { label: 'Security events', value: '24', trend: '-12%' }],
  events: ['Successful login from Chrome · just now', 'JWT access token validated · just now', 'Role permissions loaded · just now']
}));
app.get('/api/reports', authenticate, allow('admin', 'editor'), (req, res) => res.json({ reports: [
  { name: 'Weekly access overview', status: 'Ready', updated: '8 min ago' },
  { name: 'Authentication audit', status: 'Ready', updated: 'Today' },
  { name: 'Permission changes', status: 'Ready', updated: 'Yesterday' }
] }));
app.get('/api/users', authenticate, allow('admin'), (req, res) => res.json({ users: users.map(publicUser) }));
app.post('/api/users', authenticate, allow('admin'), (req, res) => {
  const { name, email, role } = req.body || {};
  if (!name || !email || !permissions[role]) return res.status(400).json({ error: 'Name, email, and a valid role are required.' });
  if (users.some((user) => user.email === String(email).toLowerCase())) return res.status(409).json({ error: 'A user with that email already exists.' });
  const user = { id: `u-${Date.now()}`, name: String(name).trim(), email: String(email).toLowerCase(), password: 'password123', role };
  users.push(user); res.status(201).json(publicUser(user));
});
app.get('/api/settings', authenticate, allow('admin'), (req, res) => res.json({ mfa: true, sessionDuration: '2 hours', auditLogs: true }));

app.listen(PORT, () => console.log(`SecureFlow running at http://127.0.0.1:${PORT}`));
