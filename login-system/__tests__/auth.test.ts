import { POST as loginHandler } from '@/app/api/auth/login/route';
import { POST as signupHandler } from '@/app/api/auth/signup/route';
import { POST as refreshHandler } from '@/app/api/auth/refresh/route';
import { POST as logoutHandler } from '@/app/api/auth/logout/route';
import { PrismaClient } from '@prisma/client';
import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import jwt from 'jsonwebtoken';

const prisma = new PrismaClient();

describe('Auth Flow', () => {
  const testUser = {
    username: 'testuser',
    email: 'test@example.com',
    password: 'Password123!'
  };

  beforeAll(async () => {
    // Clean up test user if exists
    await prisma.user.deleteMany({
      where: { email: testUser.email }
    });
  });

  afterAll(async () => {
    await prisma.user.deleteMany({
      where: { email: testUser.email }
    });
    await prisma.$disconnect();
  });

  it('should register a new user', async () => {
    const { req, res } = createMocks({
      method: 'POST',
      body: testUser
    });

    await signupHandler(req as unknown as NextRequest);
    
    expect(res._getStatusCode()).toBe(201);
    const data = JSON.parse(res._getData());
    expect(data).toHaveProperty('id');
    expect(data.email).toBe(testUser.email);
  });

  it('should login user and return tokens', async () => {
    const { req, res } = createMocks({
      method: 'POST',
      body: {
        email: testUser.email,
        password: testUser.password
      }
    });

    await loginHandler(req as unknown as NextRequest);
    
    expect(res._getStatusCode()).toBe(200);
    const data = JSON.parse(res._getData());
    expect(data).toHaveProperty('accessToken');
    expect(data).toHaveProperty('refreshToken');
  });

  it('should refresh tokens', async () => {
    // First login to get tokens
    const { req: loginReq, res: loginRes } = createMocks({
      method: 'POST',
      body: {
        email: testUser.email,
        password: testUser.password
      }
    });

    await loginHandler(loginReq as unknown as NextRequest);
    const loginData = JSON.parse(loginRes._getData());

    // Then try to refresh
    const { req: refreshReq, res: refreshRes } = createMocks({
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${loginData.refreshToken}`
      }
    });

    await refreshHandler(refreshReq as unknown as NextRequest);
    
    expect(refreshRes._getStatusCode()).toBe(200);
    const refreshData = JSON.parse(refreshRes._getData());
    expect(refreshData).toHaveProperty('accessToken');
    expect(refreshData).toHaveProperty('refreshToken');
  });

  it('should logout user', async () => {
    // First login to get tokens
    const { req: loginReq, res: loginRes } = createMocks({
      method: 'POST',
      body: {
        email: testUser.email,
        password: testUser.password
      }
    });

    await loginHandler(loginReq as unknown as NextRequest);
    const loginData = JSON.parse(loginRes._getData());

    // Then try to logout
    const { req: logoutReq, res: logoutRes } = createMocks({
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${loginData.refreshToken}`
      }
    });

    await logoutHandler(logoutReq as unknown as NextRequest);
    
    expect(logoutRes._getStatusCode()).toBe(200);
  });
});