// backend/test/app.e2e.test.js
import request from 'supertest';
import fs from 'fs';
import path from 'path';
import app from '../src/server.js';

let token;

describe('E2E API Test', () => {
  it('Login', async () => {
    const res = await request(app)
      .post('/auth/login')
      .send({ email: 'owner@example.com', password: 'Passw0rd!' })
      .expect(200);

    token = res.body.accessToken;
    expect(token).toBeDefined();
    expect(typeof token).toBe('string');
  });

  it('GET /owners/me', async () => {
    const res = await request(app)
      .get('/owners/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);

    expect(res.body).toHaveProperty('id');
    expect(res.body).toHaveProperty('displayName');
    // ✅ ตรวจเลขบัตรเจ้าของ 6 หลัก
    expect(res.body).toHaveProperty('ownerCode');
    expect(res.body.ownerCode).toMatch(/^\d{6}$/);

    // ✅ endpoint ใหม่นี้ควรมี pets[] (อาจว่างถ้ายังไม่ได้สร้าง)
    expect(res.body).toHaveProperty('pets');
    expect(Array.isArray(res.body.pets)).toBe(true);
  });

  it('GET /owners/lookup/:code', async () => {
    // ดึง ownerCode จริง
    const me = await request(app)
      .get('/owners/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);

    const code = me.body.ownerCode;

    // ✅ พบข้อมูล
    const ok = await request(app)
      .get(`/owners/lookup/${code}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(ok.body.ownerCode).toBe(code);
    expect(ok.body.ownerCode).toMatch(/^\d{6}$/);
    expect(ok.body).toHaveProperty('displayName');

    // ❌ รูปแบบไม่ถูก
    await request(app)
      .get('/owners/lookup/ABC123')
      .set('Authorization', `Bearer ${token}`)
      .expect(400);

    // ❌ ไม่พบ (เลือกโค้ดที่ต่างจากของเราแน่ ๆ)
    const noSuch = code === '000000' ? '999999' : '000000';
    await request(app)
      .get(`/owners/lookup/${noSuch}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(404);
  });

  it('CRUD /pets', async () => {
    const name = `Snowy-${Date.now().toString(36)}-${Math.floor(Math.random() * 1000)}`;

    // CREATE
    const create = await request(app)
      .post('/pets')
      .set('Authorization', `Bearer ${token}`)
      .send({ name, species: 'Dog', gender: 'MALE' })
      .expect(201);

    const id = create.body.id;
    expect(id).toBeDefined();
    expect(create.body.name).toBe(name);

    // READ
    const read = await request(app)
      .get(`/pets/${id}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(read.body.id).toBe(id);
    expect(read.body.name).toBe(name);

    // UPDATE
    const patch = await request(app)
      .patch(`/pets/${id}`)
      .set('Authorization', `Bearer ${token}`)
      .send({ bio: 'ชอบขนม' })
      .expect(200);
    expect(patch.body.id).toBe(id);
    expect(patch.body.bio).toBe('ชอบขนม');

    // DELETE
    await request(app)
      .delete(`/pets/${id}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(204);
  });

  it('Upload avatar for a pet', async () => {
    // สร้าง pet ใหม่
    const name = `T-${Date.now()}`;
    const create = await request(app)
      .post('/pets')
      .set('Authorization', `Bearer ${token}`)
      .send({ name, species: 'Dog' })
      .expect(201);
    const id = create.body.id;

    // ทำไฟล์ PNG 1x1 ชั่วคราว
    const pngBase64 =
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9b2zEAAAAASUVORK5CYII=';
    const tmp = path.join(process.cwd(), 'test-avatar.png');
    fs.writeFileSync(tmp, Buffer.from(pngBase64, 'base64'));

    // อัปโหลด (API แปลงเป็น .webp และตอบ 201)
    const up = await request(app)
      .post(`/pets/${id}/avatar`)
      .set('Authorization', `Bearer ${token}`)
      .attach('file', tmp)
      .expect(201);

    expect(typeof up.body.avatarUrl).toBe('string');
    expect(up.body.avatarUrl).toMatch(/^http:\/\/localhost:3000\/uploads\/.+\.webp$/i);

    // ตรวจซ้ำจาก GET /pets/:id
    const read = await request(app)
      .get(`/pets/${id}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(read.body.avatarUrl).toBe(up.body.avatarUrl);

    // ตรวจว่า /owners/me มี pets[] และตัวที่เพิ่งอัปโหลดมี petCode 6 หลัก
    const meAfter = await request(app)
      .get('/owners/me')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(Array.isArray(meAfter.body.pets)).toBe(true);
    const mine = meAfter.body.pets.find((p) => p.id === id);
    expect(mine).toBeDefined();
    expect(mine).toHaveProperty('petCode');
    expect(mine.petCode).toMatch(/^\d{6}$/);

    // เก็บกวาด
    fs.unlinkSync(tmp);
    await request(app)
      .delete(`/pets/${id}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(204);
  });
});
