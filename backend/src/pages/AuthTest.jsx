import { useState } from 'react';
import { api, setAccessToken } from '../api';

export default function AuthTest() {
  const [log, setLog] = useState([]);

  const add = (x) => setLog(s => [x, ...s]);

  async function doRegister() {
    const r = await api.post('/auth/register', {
      email: 'fifa@example.com',
      password: 'P@ssw0rd123',
      name: 'Fifa',
    });
    add(r.data);
  }

  async function doLogin() {
    const r = await api.post('/auth/login', {
      email: 'fifa@example.com',
      password: 'P@ssw0rd123',
    });
    setAccessToken(r.data.accessToken);
    localStorage.setItem('rt', r.data.refreshToken); // เก็บ refresh ไว้ localStorage
    add(r.data);
  }

  async function doMe() {
    const r = await api.get('/auth/me');
    add(r.data);
  }

  async function doRefresh() {
    const rt = localStorage.getItem('rt');
    const r = await api.post('/auth/refresh', { refreshToken: rt });
    setAccessToken(r.data.accessToken);
    localStorage.setItem('rt', r.data.refreshToken);
    add(r.data);
  }

  async function doLogout() {
    const rt = localStorage.getItem('rt');
    await api.post('/auth/logout', { refreshToken: rt });
    setAccessToken(null);
    localStorage.removeItem('rt');
    add({ ok: true, message: 'logged out' });
  }

  return (
    <div style={{ padding: 24 }}>
      <h2>Auth Test</h2>
      <button onClick={doRegister}>Register</button>{' '}
      <button onClick={doLogin}>Login</button>{' '}
      <button onClick={doMe}>Me</button>{' '}
      <button onClick={doRefresh}>Refresh</button>{' '}
      <button onClick={doLogout}>Logout</button>

      <pre style={{ marginTop: 16 }}>{JSON.stringify(log, null, 2)}</pre>
    </div>
  );
}
