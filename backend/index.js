const express = require('express');
const cors = require('cors');
const { Client } = require('pg');

const app = express();
app.use(cors());
app.use(express.json());

const client = new Client({
  host: process.env.DB_HOST || 'localhost', // ถ้ารันนอก Docker ใช้ localhost
  port: process.env.DB_PORT || 5432,
  user: process.env.DB_USER || 'myuser',
  password: process.env.DB_PASSWORD || 'mypassword',
  database: process.env.DB_NAME || 'testdb', // แก้ให้ตรงกับที่เก็บตาราง users
});

async function start() {
  await client.connect();
  console.log('DB connected');
  app.get('/users', async (_req, res) => {
    const r = await client.query('SELECT * FROM users ORDER BY id');
    res.json(r.rows);
  });

  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`API on http://localhost:${port}`));
}

start().catch(err => {
  console.error('Startup error:', err);
  process.exit(1);
});
