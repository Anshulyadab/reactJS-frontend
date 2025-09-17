import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { PrismaClient } from '@prisma/client';
import { GET as meHandler } from '../src/app/api/v1/user/me/route';
import { PUT as updateHandler } from '../src/app/api/v1/user/update/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { NextRequest } from 'next/server';
import bcrypt from 'bcryptjs';

const prisma = new PrismaClient();

describe('🔹 Profile API Comprehensive Tests', () => {
  let userAccessToken: string;
  let adminAccessToken: string;
  let testUserId: string;
  let adminUserId: string;

  beforeEach(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.user.deleteMany();

    // Create test user
    const testUser = await prisma.user.create({
      data: {
        username: 'testuser',
        email: 'test@example.com',
        password: await bcrypt.hash('Password123!', 10),
        role: 'USER',
        name: 'Test User',
        bio: 'Original bio',
        phone: '+1234567890'
      }
    });
    testUserId = testUser.id;

    // Create admin user
    const adminUser = await prisma.user.create({
      data: {
        username: 'admin',
        email: 'admin@example.com',
        password: await bcrypt.hash('AdminPass123!', 10),
        role: 'ADMIN',
        name: 'Admin User'
      }
    });
    adminUserId = adminUser.id;

    // Login as regular user
    const userLoginRequest = new Request('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'test@example.com',
        password: 'Password123!'
      })
    });

    const userLoginResponse = await loginHandler(userLoginRequest as unknown as NextRequest);
    const userLoginData = await userLoginResponse.json();
    userAccessToken = userLoginData.accessToken;

    // Login as admin
    const adminLoginRequest = new Request('http://localhost:3000/api/auth/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'admin@example.com',
        password: 'AdminPass123!'
      })
    });

    const adminLoginResponse = await loginHandler(adminLoginRequest as unknown as NextRequest);
    const adminLoginData = await adminLoginResponse.json();
    adminAccessToken = adminLoginData.accessToken;
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('GET /api/v1/user/me', () => {
    it('PROFILE-001: Should return user profile with correct JSON structure', async () => {
      const request = new Request('http://localhost:3000/api/v1/user/me', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await meHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);

      // JSON structure validation
      expect(data).toHaveProperty('id');
      expect(data).toHaveProperty('username');
      expect(data).toHaveProperty('role');
      expect(data).toHaveProperty('name');
      expect(data).toHaveProperty('phone');
      expect(data).toHaveProperty('bio');
      expect(data).toHaveProperty('createdAt');
      expect(data).toHaveProperty('updatedAt');

      // Field value validation
      expect(data.id).toBe(testUserId);
      expect(data.username).toBe('testuser');
      expect(data.role).toBe('USER');
      expect(data.name).toBe('Test User');
      expect(data.phone).toBe('+1234567890');
      expect(data.bio).toBe('Original bio');

      // Data type validation
      expect(typeof data.id).toBe('string');
      expect(typeof data.username).toBe('string');
      expect(typeof data.role).toBe('string');
      expect(typeof data.name).toBe('string');
      expect(typeof data.phone).toBe('string');
      expect(typeof data.bio).toBe('string');
      expect(typeof data.createdAt).toBe('string');
      expect(typeof data.updatedAt).toBe('string');

      // Date format validation
      expect(new Date(data.createdAt).toISOString()).toBe(data.createdAt);
      expect(new Date(data.updatedAt).toISOString()).toBe(data.updatedAt);
    });

    it('PROFILE-002: Should return 401 for missing authorization', async () => {
      const request = new Request('http://localhost:3000/api/v1/user/me', {
        method: 'GET',
        headers: { 'Content-Type': 'application/json' }
      });

      const response = await meHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
      expect(typeof data.error).toBe('string');
    });

    it('PROFILE-003: Should return 401 for invalid token', async () => {
      const request = new Request('http://localhost:3000/api/v1/user/me', {
        method: 'GET',
        headers: {
          'Authorization': 'Bearer invalid-token',
          'Content-Type': 'application/json'
        }
      });

      const response = await meHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
    });

    it('PROFILE-004: Should not expose sensitive fields', async () => {
      const request = new Request('http://localhost:3000/api/v1/user/me', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await meHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Should not expose sensitive fields
      expect(data).not.toHaveProperty('password');
      expect(data).not.toHaveProperty('email');
      expect(data).not.toHaveProperty('twoFactorSecret');
    });
  });

  describe('PUT /api/v1/user/update', () => {
    it('PROFILE-005: Should update profile with valid data and return correct JSON', async () => {
      const updateData = {
        name: 'Updated Name',
        bio: 'Updated bio content',
        phone: '+9876543210'
      };

      const request = new Request('http://localhost:3000/api/v1/user/update', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(updateData)
      });

      const response = await updateHandler(request as unknown as NextRequest);
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);

      // JSON structure validation
      expect(data).toHaveProperty('id');
      expect(data).toHaveProperty('username');
      expect(data).toHaveProperty('role');
      expect(data).toHaveProperty('name');
      expect(data).toHaveProperty('phone');
      expect(data).toHaveProperty('bio');
      expect(data).toHaveProperty('updatedAt');

      // Updated field validation
      expect(data.name).toBe(updateData.name);
      expect(data.bio).toBe(updateData.bio);
      expect(data.phone).toBe(updateData.phone);

      // Unchanged field validation
      expect(data.id).toBe(testUserId);
      expect(data.username).toBe('testuser');
      expect(data.role).toBe('USER');

      // Verify database was updated
      const updatedUser = await prisma.user.findUnique({
        where: { id: testUserId }
      });
      expect(updatedUser?.name).toBe(updateData.name);
      expect(updatedUser?.bio).toBe(updateData.bio);
      expect(updatedUser?.phone).toBe(updateData.phone);
    });

    it('PROFILE-006: Should validate input data and return 400 for invalid data', async () => {
      const invalidData = {
        name: '', // Empty name should fail
        phone: 'invalid-phone-format',
        bio: 'x'.repeat(501) // Too long bio
      };

      const request = new Request('http://localhost:3000/api/v1/user/update', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(invalidData)
      });

      const response = await updateHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('Invalid input');
      expect(data).toHaveProperty('details');
    });

    it('PROFILE-007: Should return 401 for missing authorization', async () => {
      const updateData = { name: 'New Name' };

      const request = new Request('http://localhost:3000/api/v1/user/update', {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(updateData)
      });

      const response = await updateHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
    });

    it('PROFILE-008: Should allow partial updates', async () => {
      const partialUpdate = { name: 'Only Name Updated' };

      const request = new Request('http://localhost:3000/api/v1/user/update', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(partialUpdate)
      });

      const response = await updateHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.name).toBe('Only Name Updated');
      expect(data.bio).toBe('Original bio'); // Should remain unchanged
      expect(data.phone).toBe('+1234567890'); // Should remain unchanged
    });

    it('PROFILE-009: Should create audit log for profile updates', async () => {
      const updateData = { name: 'Audit Test Name' };

      const request = new Request('http://localhost:3000/api/v1/user/update', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(updateData)
      });

      await updateHandler(request as unknown as NextRequest);

      // Check audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUserId,
          action: 'PROFILE_UPDATE'
        }
      });

      expect(auditLog).toBeTruthy();
      const details = JSON.parse(auditLog!.details as string);
      expect(details.targetUserId).toBe(testUserId);
      expect(details.changes).toEqual(updateData);
    });

    it('PROFILE-010: Should handle empty update gracefully', async () => {
      const request = new Request('http://localhost:3000/api/v1/user/update', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({})
      });

      const response = await updateHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.name).toBe('Test User'); // Should remain unchanged
    });

    it('PROFILE-011: Should validate URL format for avatar field', async () => {
      const updateData = {
        avatar: 'not-a-valid-url'
      };

      const request = new Request('http://localhost:3000/api/v1/user/update', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(updateData)
      });

      const response = await updateHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('Invalid input');
    });

    it('PROFILE-012: Should accept valid avatar URL', async () => {
      const updateData = {
        avatar: 'https://example.com/avatar.jpg'
      };

      const request = new Request('http://localhost:3000/api/v1/user/update', {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(updateData)
      });

      const response = await updateHandler(request as unknown as NextRequest);
      expect(response.status).toBe(200);
    });
  });

  describe('Profile Security Tests', () => {
    it('PROFILE-013: Should prevent users from updating other users profiles', async () => {
      // Create another user
      const otherUser = await prisma.user.create({
        data: {
          username: 'otheruser',
          email: 'other@example.com',
          password: await bcrypt.hash('Password123!', 10),
          role: 'USER'
        }
      });

      const updateData = { name: 'Hacked Name' };

      const request = new Request(`http://localhost:3000/api/v1/user/update?userId=${otherUser.id}`, {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(updateData)
      });

      const response = await updateHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(403);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('Forbidden');
    });

    it('PROFILE-014: Should allow admin to update other users profiles', async () => {
      const updateData = { name: 'Admin Updated Name' };

      const request = new Request(`http://localhost:3000/api/v1/user/update?userId=${testUserId}`, {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${adminAccessToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify(updateData)
      });

      const response = await updateHandler(request as unknown as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.name).toBe('Admin Updated Name');
    });
  });

  describe('Profile Response Headers', () => {
    it('PROFILE-015: Should return correct content-type header', async () => {
      const request = new Request('http://localhost:3000/api/v1/user/me', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await meHandler(request as unknown as NextRequest);

      expect(response.headers.get('content-type')).toBe('application/json');
    });

    it('PROFILE-016: Should not expose sensitive headers', async () => {
      const request = new Request('http://localhost:3000/api/v1/user/me', {
        method: 'GET',
        headers: {
          'Authorization': `Bearer ${userAccessToken}`,
          'Content-Type': 'application/json'
        }
      });

      const response = await meHandler(request as unknown as NextRequest);

      // Should not expose internal server information
      expect(response.headers.get('server')).toBeNull();
      expect(response.headers.get('x-powered-by')).toBeNull();
    });
  });
});