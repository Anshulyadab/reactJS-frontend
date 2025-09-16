import { POST as loginHandler } from '@/app/api/auth/login/route';
import { GET as meHandler } from '@/app/api/v1/user/me/route';
import { PUT as updateHandler } from '@/app/api/v1/user/update/route';
import { PrismaClient } from '@prisma/client';
import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';

const prisma = new PrismaClient();

describe('User Profile API', () => {
  let userAccessToken: string;
  let adminAccessToken: string;
  let testUserId: string;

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
    const user = await prisma.user.create({
      data: testUser
    });
    testUserId = user.id;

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

    await loginHandler(userReq as unknown as unknown as NextRequest);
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

    await loginHandler(adminReq as unknown as unknown as NextRequest);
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

  describe('GET /api/v1/user/me', () => {
    it('should return user profile when authenticated', async () => {
      const { req, res } = createMocks({
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`
        }
      });

      await meHandler(req as unknown as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(200);
      const data = JSON.parse(res._getData());
      expect(data.email).toBe(testUser.email);
      expect(data.role).toBe('USER');
    });

    it('should return 401 when not authenticated', async () => {
      const { req, res } = createMocks({
        method: 'GET'
      });

      await meHandler(req as unknown as unknown as NextRequest);
      expect(res._getStatusCode()).toBe(401);
    });
  });

  describe('PUT /api/v1/user/update', () => {
    const updateData = {
      name: 'Updated Name',
      bio: 'Updated bio',
      phone: '+1234567890'
    };

    it('should update own profile when authenticated', async () => {
      const { req, res } = createMocks({
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`
        },
        body: updateData
      });

      await updateHandler(req as unknown as unknown as NextRequest);
      
      expect(res._getStatusCode()).toBe(200);
      const data = JSON.parse(res._getData());
      expect(data.name).toBe(updateData.name);
      expect(data.bio).toBe(updateData.bio);
      expect(data.phone).toBe(updateData.phone);
    });

    it('should return 401 when not authenticated', async () => {
      const { req, res } = createMocks({
        method: 'PUT',
        body: updateData
      });

      await updateHandler(req as unknown as unknown as NextRequest);
      expect(res._getStatusCode()).toBe(401);
    });

    it('should validate input data', async () => {
      const { req, res } = createMocks({
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`
        },
        body: {
          name: '', // Empty name should fail validation
          phone: 'invalid-phone' // Invalid phone format
        }
      });

      await updateHandler(req as unknown as unknown as NextRequest);
      expect(res._getStatusCode()).toBe(400);
    });

    it('should allow admin to update other users', async () => {
      const { req, res } = createMocks({
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${adminAccessToken}`
        },
        body: {
          ...updateData,
          userId: testUserId // Specify user to update
        }
      });

      await updateHandler(req as unknown as unknown as NextRequest);
      expect(res._getStatusCode()).toBe(200);
    });
  });
});
