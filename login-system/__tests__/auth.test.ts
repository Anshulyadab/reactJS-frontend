import { createMocks } from 'node-mocks-http';
import signupHandler from '../pages/api/auth/signup';
import loginHandler from '../pages/api/auth/login';
import { PrismaClient } from '../node_modules/.prisma/client-test';
import bcrypt from 'bcrypt';

const prisma = new PrismaClient();

describe('Auth Flow', () => {
  const timestamp = Date.now();
  const testUser = {
    username: `testuser_${timestamp}`,
    password: 'Password123!'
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
          { username: testUser.username }
        ]
      }
    });
    await prisma.$disconnect();
  });

  it('should signup user', async () => {
    const { req, res } = createMocks({
      method: 'POST',
      body: testUser,
    });

    await signupHandler(req, res);

    expect(res._getStatusCode()).toBe(201);
    const data = JSON.parse(res._getData());
    expect(data.user).toHaveProperty('id');
    expect(data.user.username).toBe(testUser.username);
  });

  it('should login user and return tokens', async () => {
    // First ensure user exists by running signup
    const { req: signupReq, res: signupRes } = createMocks({
      method: 'POST',
      body: testUser,
    });

    await signupHandler(signupReq, signupRes);

    // Now attempt login
    const { req, res } = createMocks({
      method: 'POST',
      body: {
        username: testUser.username,
        password: testUser.password
      },
    });

    await loginHandler(req, res);

    expect(res._getStatusCode()).toBe(200);
    const data = JSON.parse(res._getData());
    expect(data).toHaveProperty('accessToken');
    expect(data).toHaveProperty('refreshToken');
    expect(data.user).toHaveProperty('id');
    expect(data.user.username).toBe(testUser.username);
  });

  it('should fail login with wrong password', async () => {
    // First ensure user exists
    const { req: signupReq, res: signupRes } = createMocks({
      method: 'POST',
      body: testUser,
    });

    await signupHandler(signupReq, signupRes);

    // Now attempt login with wrong password
    const { req, res } = createMocks({
      method: 'POST',
      body: {
        username: testUser.username,
        password: 'wrongpassword'
      },
    });

    await loginHandler(req, res);

    expect(res._getStatusCode()).toBe(401);
    const data = JSON.parse(res._getData());
    expect(data).toHaveProperty('error');
  });

  it('should fail signup with duplicate username', async () => {
    // First signup
    const { req: firstReq, res: firstRes } = createMocks({
      method: 'POST',
      body: testUser,
    });

    await signupHandler(firstReq, firstRes);

    // Try to signup again with same username
    const { req, res } = createMocks({
      method: 'POST',
      body: testUser,
    });

    await signupHandler(req, res);

    expect(res._getStatusCode()).toBe(409);
    const data = JSON.parse(res._getData());
    expect(data).toHaveProperty('error');
  });
});
