import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { POST as refreshHandler } from '../src/app/api/auth/refresh/route';
import { POST as logoutHandler } from '../src/app/api/auth/logout/route';
import { PrismaClient } from '@prisma/client';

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

    const response = await signupHandler(request);
    
    if (response.status !== 201) {
      const errorData = await response.json();
      console.error('Signup failed:', errorData);
    }
    
    const data = await response.json();

    expect(response.status).toBe(201);
    expect(data).toHaveProperty('id');
    expect(data.email).toBe(testUser.email);
    expect(data.username).toBe(testUser.username);
  });

  it('should login user and return tokens', async () => {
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

    const response = await loginHandler(request);
    const data = await response.json();

    expect(response.status).toBe(200);
    expect(data).toHaveProperty('accessToken');
    expect(data).toHaveProperty('refreshToken');
    expect(data.user.email).toBe(testUser.email);
  });

  it('should refresh tokens', async () => {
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

    const loginResponse = await loginHandler(loginRequest);
    const loginData = await loginResponse.json();

    // Then try to refresh
    const refreshRequest = new Request('http://localhost:3000/api/auth/refresh', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${loginData.refreshToken}`
      }
    });

    const refreshResponse = await refreshHandler(refreshRequest);
    const refreshData = await refreshResponse.json();

    expect(refreshResponse.status).toBe(200);
    expect(refreshData).toHaveProperty('accessToken');
    expect(refreshData).toHaveProperty('refreshToken');
  });

  it('should logout user', async () => {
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

    const loginResponse = await loginHandler(loginRequest);
    const loginData = await loginResponse.json();

    // Then try to logout
    const logoutRequest = new Request('http://localhost:3000/api/auth/logout', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${loginData.accessToken}`
      }
    });

    const logoutResponse = await logoutHandler(logoutRequest);

    expect(logoutResponse.status).toBe(200);
  });
});