import axios from 'axios';

export const api = axios.create({
  baseURL: import.meta.env.VITE_API_URL || 'http://localhost:3000',
});

// — ตัวอย่าง interceptor สำหรับแนบ access token —
let accessToken = null;
export function setAccessToken(t) { accessToken = t; }

api.interceptors.request.use((config) => {
  if (accessToken) config.headers.Authorization = `Bearer ${accessToken}`;
  return config;
});
