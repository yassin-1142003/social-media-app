import request from 'supertest';
import { app } from '../src/app';
import { setupTestDB, teardownTestDB, resetDB } from './helpers/db';
import { User } from '../src/models/User';

describe('Auth', () => {
  beforeAll(async () => {
    await setupTestDB();
  });
  afterAll(async () => {
    await teardownTestDB();
  });
  afterEach(async () => {
    await resetDB();
  });

  it('registers and logs in a user', async () => {
    const reg = await request(app).post('/api/auth/register').send({ email: 'a@test.com', password: 'password123', name: 'A' }).expect(201);
    expect(reg.body.tokens.accessToken).toBeTruthy();

    const login = await request(app).post('/api/auth/login').send({ email: 'a@test.com', password: 'password123' }).expect(200);
    expect(login.body.tokens.accessToken).toBeTruthy();
  });

  it('refreshes token', async () => {
    const reg = await request(app).post('/api/auth/register').send({ email: 'b@test.com', password: 'password123', name: 'B' }).expect(201);
    const refresh = await request(app).post('/api/auth/refresh').send({ refreshToken: reg.body.tokens.refreshToken }).expect(200);
    expect(refresh.body.tokens.accessToken).toBeTruthy();
  });

  it('updates password', async () => {
    const reg = await request(app).post('/api/auth/register').send({ email: 'c@test.com', password: 'password123', name: 'C' }).expect(201);
    const token = reg.body.tokens.accessToken;
    await request(app)
      .post('/api/auth/password')
      .set('Authorization', `Bearer ${token}`)
      .send({ oldPassword: 'password123', newPassword: 'newpass123' })
      .expect(200);

    await request(app).post('/api/auth/login').send({ email: 'c@test.com', password: 'newpass123' }).expect(200);
  });

  it('email update request and verification', async () => {
    const reg = await request(app).post('/api/auth/register').send({ email: 'd@test.com', password: 'password123', name: 'D' }).expect(201);
    const token = reg.body.tokens.accessToken;
    const r = await request(app)
      .post('/api/auth/email/update-request')
      .set('Authorization', `Bearer ${token}`)
      .send({ newEmail: 'newd@test.com' })
      .expect(200);
    expect(r.body.status).toBe('sent');
  });
});
