const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = 3000;
const SECRET_KEY = 'webmail-secret-2026';

app.use(cors());
app.use(express.json());
app.use('/uploads', express.static('uploads'));

if (!fs.existsSync('uploads')) fs.mkdirSync('uploads');

const storage = multer.diskStorage({
  destination: 'uploads/',
  filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname)
});
const upload = multer({ storage });

const db = new sqlite3.Database('./database.db');

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, email TEXT UNIQUE, password TEXT)`);
  db.run(`CREATE TABLE IF NOT EXISTS emails (
    id INTEGER PRIMARY KEY,
    from_email TEXT,
    to_email TEXT,
    subject TEXT,
    body TEXT,
    attachment TEXT,
    folder TEXT DEFAULT 'inbox',
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    is_read INTEGER DEFAULT 0
  )`);
});

const authenticate = (req, res, next) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'Unauthorized' });
  try {
    req.user = jwt.verify(token, SECRET_KEY);
    next();
  } catch (err) {
    res.status(401).json({ error: 'Invalid token' });
  }
};

// Register & Login
app.post('/register', async (req, res) => {
  const { username, email, password } = req.body;
  const hashed = await bcrypt.hash(password, 10);
  db.run('INSERT INTO users (username, email, password) VALUES (?, ?, ?)', [username, email, hashed], (err) => {
    if (err) return res.status(400).json({ error: 'User already exists' });
    res.json({ message: 'Registration successful!' });
  });
});

app.post('/login', (req, res) => {
  const { email, password } = req.body;
  db.get('SELECT * FROM users WHERE email = ?', [email], async (err, user) => {
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }
    const token = jwt.sign({ id: user.id, email: user.email }, SECRET_KEY, { expiresIn: '24h' });
    res.json({ token, user: { username: user.username, email: user.email } });
  });
});

// Get Emails (Inbox / Sent)
app.get('/emails', authenticate, (req, res) => {
  const { folder = 'inbox' } = req.query;
  const query = folder === 'sent'
    ? 'SELECT * FROM emails WHERE from_email = ? AND folder = "sent" ORDER BY timestamp DESC'
    : 'SELECT * FROM emails WHERE to_email = ? AND folder = "inbox" ORDER BY timestamp DESC';
  
  db.all(query, [req.user.email], (err, emails) => res.json(emails));
});

// Search
app.get('/emails/search', authenticate, (req, res) => {
  const { q } = req.query;
  const term = `%${q}%`;
  db.all(`SELECT * FROM emails WHERE (to_email = ? OR from_email = ?) 
          AND (subject LIKE ? OR body LIKE ? OR from_email LIKE ?)
          ORDER BY timestamp DESC`,
    [req.user.email, req.user.email, term, term, term], (err, emails) => res.json(emails));
});

// Send Email + Attachment
app.post('/emails', authenticate, upload.single('attachment'), (req, res) => {
  const { to, subject, body } = req.body;
  const attachment = req.file ? req.file.filename : null;

  db.run(`INSERT INTO emails (from_email, to_email, subject, body, attachment, folder) 
          VALUES (?, ?, ?, ?, ?, 'sent')`,
    [req.user.email, to, subject, body, attachment], (err) => {
      if (err) return res.status(500).json({ error: 'Failed to send email' });
      res.json({ message: 'Email sent successfully' });
    });
});

// Mark as Read
app.put('/emails/:id/read', authenticate, (req, res) => {
  db.run('UPDATE emails SET is_read = 1 WHERE id = ?', [req.params.id]);
  res.json({ success: true });
});

app.listen(PORT, () => console.log(`🚀 Webmail Backend running on http://localhost:${PORT}`));