const { Client } = require('pg');

(async () => {
  console.log('Starting...');
  const client = new Client({
    host: 'localhost',   // รันจาก Windows → ใช้ localhost
    port: 5432,
    user: 'myuser',
    password: 'mypassword',
    database: 'testdb',  // ถ้า users อยู่ใน mydatabase ให้เปลี่ยนเป็น 'mydatabase'
  });

  try {
    await client.connect();
    console.log('Connected!');
    const res = await client.query('SELECT * FROM users');
    console.log('Rows:', res.rowCount);
    console.log(res.rows);
  } catch (err) {
    console.error('DB ERROR:', err);
  } finally {
    await client.end();
    console.log('Done.');
  }
})();
