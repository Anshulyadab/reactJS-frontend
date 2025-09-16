import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { POST as refreshHandler } from '../src/app/api/auth/refresh/route';
import { POST as logoutHandler } from '../src/app/api/auth/logout/route';
import { PrismaClient } from '@prisma/client';
import { NextRequest } from 'next/server';

const prisma = new PrismaClient();

describe('Auth Flow', () => {
  const timestamp = Date.now();
  const testUser = {
    username: `testuser_${timestamp}`,
    email: `test_${timestamp}@example.com`,
    password: 'Password123!',
    role: 'USER'
  };

  beforeAll(async () => {
    // Clean up any existing test data
    await prisma.refreshToken.deleteMany({});
    await prisma.session.deleteMany({});
    await prisma.auditLog.deleteMany({});
    await prisma.backupCode.deleteMany({});
    await prisma.user.deleteMany({
      where: {
        OR: [
          { email: testUser.email },
          { username: testUser.username }
        ]
      }
    });
  });

  afterAll(async () => {
    // Clean up test data
    await prisma.refreshToken.deleteMany({});
    await prisma.session.deleteMany({});
    await prisma.auditLog.deleteMany({});
    await prisma.backupCode.deleteMany({});
    await prisma.user.deleteMany({
      where: {
        OR: [
          { email: testUser.email },
          { username: testUser.username }
        ]
      }
    });
    await prisma.$disconnect();
  });

  it('should signup user', async () => {
    const request = new Request('http://localhost:3000/api/auth/signup', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(testUser)
    });

    const response = await signupHandler(request as unknown as NextRequest);
    
    if (response.status !== 201) {
      const errorData = await response.json();
      console.error('Signup failed:', errorData);
    }
    
    const data = await response.json();

    expect(response.status).toBe(201);
    expect(data.user).toHaveProperty('id');
    expect(data.user.email).toBe(testUser.email);
    expect(data.user.username).toBe(testUser.username);
  });

  it('should login user and return tokens', async () => {
    // First ensure user exists by running signup
    const signupRequest = new Request('http://localhost:3000/api/auth/signup', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(testUser)
    });

    await signupHandler(signupRequest as unknown as NextRequest);

    // Now attempt login
    const request = new Request('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email: testUser.email,
        password: testUser.password
      })
    });

    const response = await loginHandler(request as unknown as NextRequest as unknown as NextRequest);
    const data = await response.json();

    expect(response.status).toBe(200);
    expect(data).toHaveProperty('accessToken');
    expect(data).toHaveProperty('refreshToken');
    expect(data.user.email).toBe(testUser.email);
  });

  it('should refresh tokens', async () => {
    // First ensure user exists by running signup
    const signupRequest = new Request('http://localhost:3000/api/auth/signup', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(testUser)
    });

    await signupHandler(signupRequest as unknown as NextRequest);

    // First login to get tokens
    const loginRequest = new Request('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email: testUser.email,
        password: testUser.password
      })
    });

    const loginResponse = await loginHandler(loginRequest as unknown as NextRequest);
    const loginData = await loginResponse.json();

    // Then try to refresh
    const refreshRequest = new Request('http://localhost:3000/api/auth/refresh', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${loginData.refreshToken}`
      }
    });

    const refreshResponse = await refreshHandler(refreshRequest as unknown as NextRequest);
    const refreshData = await refreshResponse.json();

    expect(refreshResponse.status).toBe(200);
    expect(refreshData).toHaveProperty('accessToken');
    expect(refreshData).toHaveProperty('refreshToken');
  });

  it('should logout user', async () => {
    // First ensure user exists by running signup
    const signupRequest = new Request('http://localhost:3000/api/auth/signup', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(testUser)
    });

    await signupHandler(signupRequest as unknown as NextRequest);

    // First login to get tokens
    const loginRequest = new Request('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        email: testUser.email,
        password: testUser.password
      })
    });

    const loginResponse = await loginHandler(loginRequest as unknown as NextRequest);
    const loginData = await loginResponse.json();

    // Then try to logout
    const logoutRequest = new Request('http://localhost:3000/api/auth/logout', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${loginData.accessToken}`
      }
    });

    const logoutResponse = await logoutHandler(logoutRequest as unknown as NextRequest);

    expect(logoutResponse.status).toBe(200);
  });
});
