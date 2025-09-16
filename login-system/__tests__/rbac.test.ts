import { POST as loginHandler } from '@/app/api/auth/login/route';
import { GET as meHandler } from '@/app/api/v1/user/me/route';
import { GET as statsHandler } from '@/app/api/admin/stats/route';
import { PrismaClient } from '@prisma/client';
import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';

const prisma = new PrismaClient();

describe('RBAC', () => {
  let userAccessToken: string;
  let adminAccessToken: string;

  const testUser = {
    username: 'testuser',
    email: 'user@example.com',
    password: 'Password123!',
    role: 'USER'
  };

  const testAdmin = {
    username: 'testadmin',
    email: 'admin@example.com',
    password: 'Password123!',
    role: 'ADMIN'
  };

  beforeAll(async () => {
    // Clean up test users
    await prisma.user.deleteMany({
      where: {
        email: {
          in: [testUser.email, testAdmin.email]
        }
      }
    });

    // Create test users
    await prisma.user.create({
      data: testUser
    });

    await prisma.user.create({
      data: testAdmin
    });

    // Login as user
    const { req: userReq, res: userRes } = createMocks({
      method: 'POST',
      body: {
        email: testUser.email,
        password: testUser.password
      }
    });

    await loginHandler(userReq as unknown as NextRequest);
    const userData = JSON.parse(userRes._getData());
    userAccessToken = userData.accessToken;

    // Login as admin
    const { req: adminReq, res: adminRes } = createMocks({
      method: 'POST',
      body: {
        email: testAdmin.email,
        password: testAdmin.password
      }
    });

    await loginHandler(adminReq as unknown as NextRequest);
    const adminData = JSON.parse(adminRes._getData());
    adminAccessToken = adminData.accessToken;
  });

  afterAll(async () => {
    await prisma.user.deleteMany({
      where: {
        email: {
          in: [testUser.email, testAdmin.email]
        }
      }
    });
    await prisma.$disconnect();
  });

  describe('User Profile Access', () => {
    it('should allow users to access their own profile', async () => {
      const { req, res } = createMocks({
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`
        }
      });

      await meHandler(req as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(200);
      const data = JSON.parse(res._getData());
      expect(data.email).toBe(testUser.email);
    });
  });

  describe('Admin Stats Access', () => {
    it('should deny access to stats for regular users', async () => {
      const { req, res } = createMocks({
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`
        }
      });

      await statsHandler(req as unknown as NextRequest);
      expect(res._getStatusCode()).toBe(403);
    });

    it('should allow admins to access stats', async () => {
      const { req, res } = createMocks({
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${adminAccessToken}`
        }
      });

      await statsHandler(req as unknown as NextRequest);
      expect(res._getStatusCode()).toBe(200);
    });
  });
});