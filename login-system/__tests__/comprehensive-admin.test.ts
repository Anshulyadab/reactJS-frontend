import request from 'supertest';
import { NextRequest } from 'next/server';
import { createMocks } from 'node-mocks-http';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

// Import route handlers
import { GET as getUsersHandler } from '../src/app/api/admin/users/route';
import { PUT as promoteUserHandler } from '../src/app/api/admin/users/[id]/promote/route';
import { DELETE as deleteUserHandler } from '../src/app/api/admin/users/[id]/route';
import { DELETE as revokeSessionsHandler } from '../src/app/api/admin/sessions/route';

const prisma = new PrismaClient();

describe('Admin API Comprehensive Tests', () => {
  let adminUser: any;
  let regularUser: any;
  let adminToken: string;
  let regularToken: string;

  beforeAll(async () => {
    // Clean up existing test data
    await prisma.auditLog.deleteMany({});
    await prisma.refreshToken.deleteMany({});
    await prisma.user.deleteMany({});

    // Create admin user
    const hashedPassword = await bcrypt.hash('AdminPass@123', 12);
    adminUser = await prisma.user.create({
      data: {
        username: 'admin_test',
        email: 'admin@test.com',
        password: hashedPassword,
        role: 'ADMIN'
      }
    });

    // Create regular user
    const regularHashedPassword = await bcrypt.hash('UserPass@123', 12);
    regularUser = await prisma.user.create({
      data: {
        username: 'user_test',
        email: 'user@test.com',
        password: regularHashedPassword,
        role: 'USER'
      }
    });

    // Generate tokens
    adminToken = jwt.sign(
      { userId: adminUser.id, username: adminUser.username, role: adminUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );

    regularToken = jwt.sign(
      { userId: regularUser.id, username: regularUser.username, role: regularUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );
  });

  afterAll(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany({});
    await prisma.refreshToken.deleteMany({});
    await prisma.user.deleteMany({});
    await prisma.$disconnect();
  });

  describe('GET /api/admin/users - List Users', () => {
    test('should return users list with proper JSON structure for admin', async () => {
      const { req } = createMocks({
        method: 'GET',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'x-forwarded-for': '127.0.0.1',
          'user-agent': 'test-agent'
        }
      });

      // Add user property to request
      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await getUsersHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data).toHaveProperty('users');
      expect(data).toHaveProperty('total');
      expect(Array.isArray(data.users)).toBe(true);
      expect(data.total).toBeGreaterThan(0);

      // Validate user object structure
      const user = data.users[0];
      expect(user).toHaveProperty('id');
      expect(user).toHaveProperty('username');
      expect(user).toHaveProperty('email');
      expect(user).toHaveProperty('role');
      expect(user).toHaveProperty('name');
      expect(user).toHaveProperty('twoFactorEnabled');
      expect(user).toHaveProperty('createdAt');
      expect(user).toHaveProperty('updatedAt');
      expect(user).toHaveProperty('_count');
      expect(user._count).toHaveProperty('sessions');
      expect(user._count).toHaveProperty('refreshTokens');

      // Validate data types
      expect(typeof user.id).toBe('string');
      expect(typeof user.username).toBe('string');
      expect(typeof user.role).toBe('string');
      expect(typeof user.twoFactorEnabled).toBe('boolean');
      expect(typeof user._count.sessions).toBe('number');
      expect(typeof user._count.refreshTokens).toBe('number');
    });

    test('should deny access for non-admin users', async () => {
      const { req } = createMocks({
        method: 'GET',
        headers: {
          'authorization': `Bearer ${regularToken}`
        }
      });

      (req as any).user = { id: regularUser.id, username: regularUser.username, role: regularUser.role };

      const response = await getUsersHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(403);
      expect(data).toHaveProperty('error');
      expect(data.error).toContain('Admin access required');
    });

    test('should deny access without authentication', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await getUsersHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(401);
      expect(data).toHaveProperty('error');
    });

    test('should create audit log for admin action', async () => {
      const { req } = createMocks({
        method: 'GET',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'x-forwarded-for': '127.0.0.1',
          'user-agent': 'test-agent'
        }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      await getUsersHandler(req as NextRequest);

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_LIST_USERS'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog?.details).toContain(`Admin ${adminUser.username} listed all users`);
      expect(auditLog?.ipAddress).toBe('127.0.0.1');
      expect(auditLog?.userAgent).toBe('test-agent');
    });
  });

  describe('PUT /api/admin/users/[id]/promote - Promote User', () => {
    test('should promote user to admin with proper JSON structure', async () => {
      const { req } = createMocks({
        method: 'PUT',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json',
          'x-forwarded-for': '127.0.0.1',
          'user-agent': 'test-agent'
        },
        body: { role: 'ADMIN' }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await promoteUserHandler(req as NextRequest, { params: { id: regularUser.id } });
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data).toHaveProperty('message');
      expect(data).toHaveProperty('user');
      expect(data.message).toContain(`User ${regularUser.username} role updated to ADMIN`);

      // Validate user object structure
      expect(data.user).toHaveProperty('id');
      expect(data.user).toHaveProperty('username');
      expect(data.user).toHaveProperty('email');
      expect(data.user).toHaveProperty('role');
      expect(data.user).toHaveProperty('updatedAt');
      expect(data.user.role).toBe('ADMIN');
      expect(data.user.id).toBe(regularUser.id);
    });

    test('should demote admin to user', async () => {
      const { req } = createMocks({
        method: 'PUT',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json'
        },
        body: { role: 'USER' }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await promoteUserHandler(req as NextRequest, { params: { id: regularUser.id } });
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data.user.role).toBe('USER');
    });

    test('should prevent self-demotion', async () => {
      const { req } = createMocks({
        method: 'PUT',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json'
        },
        body: { role: 'USER' }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await promoteUserHandler(req as NextRequest, { params: { id: adminUser.id } });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('Cannot demote yourself from admin role');
    });

    test('should return 404 for non-existent user', async () => {
      const { req } = createMocks({
        method: 'PUT',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json'
        },
        body: { role: 'ADMIN' }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await promoteUserHandler(req as NextRequest, { params: { id: 'non-existent-id' } });
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('User not found');
    });

    test('should validate role input', async () => {
      const { req } = createMocks({
        method: 'PUT',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json'
        },
        body: { role: 'INVALID_ROLE' }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await promoteUserHandler(req as NextRequest, { params: { id: regularUser.id } });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('Invalid request data');
      expect(data).toHaveProperty('details');
    });

    test('should create audit log for promotion', async () => {
      const { req } = createMocks({
        method: 'PUT',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json',
          'x-forwarded-for': '127.0.0.1',
          'user-agent': 'test-agent'
        },
        body: { role: 'ADMIN' }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      await promoteUserHandler(req as NextRequest, { params: { id: regularUser.id } });

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_PROMOTE_USER'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog?.details).toContain(`Admin ${adminUser.username} changed role of ${regularUser.username}`);
      expect(auditLog?.ipAddress).toBe('127.0.0.1');
      expect(auditLog?.userAgent).toBe('test-agent');
    });
  });

  describe('DELETE /api/admin/users/[id] - Delete User', () => {
    let userToDelete: any;

    beforeEach(async () => {
      // Create a user to delete
      const hashedPassword = await bcrypt.hash('DeleteMe@123', 12);
      userToDelete = await prisma.user.create({
        data: {
          username: 'delete_me',
          email: 'delete@test.com',
          password: hashedPassword,
          role: 'USER'
        }
      });
    });

    test('should delete user with proper JSON structure', async () => {
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'x-forwarded-for': '127.0.0.1',
          'user-agent': 'test-agent'
        }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await deleteUserHandler(req as NextRequest, { params: { id: userToDelete.id } });
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data).toHaveProperty('message');
      expect(data.message).toContain(`User ${userToDelete.username} deleted successfully`);

      // Verify user is actually deleted
      const deletedUser = await prisma.user.findUnique({
        where: { id: userToDelete.id }
      });
      expect(deletedUser).toBeNull();
    });

    test('should prevent self-deletion', async () => {
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'authorization': `Bearer ${adminToken}`
        }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await deleteUserHandler(req as NextRequest, { params: { id: adminUser.id } });
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('Cannot delete your own account');
    });

    test('should return 404 for non-existent user', async () => {
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'authorization': `Bearer ${adminToken}`
        }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await deleteUserHandler(req as NextRequest, { params: { id: 'non-existent-id' } });
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('User not found');
    });

    test('should create audit log for deletion', async () => {
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'x-forwarded-for': '127.0.0.1',
          'user-agent': 'test-agent'
        }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      await deleteUserHandler(req as NextRequest, { params: { id: userToDelete.id } });

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_DELETE_USER'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog?.details).toContain(`Admin ${adminUser.username} deleted user ${userToDelete.username}`);
      expect(auditLog?.ipAddress).toBe('127.0.0.1');
      expect(auditLog?.userAgent).toBe('test-agent');
    });
  });

  describe('DELETE /api/admin/sessions - Revoke User Sessions', () => {
    let targetUser: any;
    let refreshToken: any;

    beforeEach(async () => {
      // Create a user with sessions
      const hashedPassword = await bcrypt.hash('SessionUser@123', 12);
      targetUser = await prisma.user.create({
        data: {
          username: 'session_user',
          email: 'session@test.com',
          password: hashedPassword,
          role: 'USER'
        }
      });

      // Create a refresh token for the user
      refreshToken = await prisma.refreshToken.create({
        data: {
          userId: targetUser.id,
          jti: 'test-jti-123',
          token: 'test-token-hash',
          expiresAt: new Date(Date.now() + 7 * 24 * 60 * 60 * 1000),
          ipAddress: '127.0.0.1',
          userAgent: 'test-agent'
        }
      });
    });

    test('should revoke all user sessions with proper JSON structure', async () => {
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json',
          'x-forwarded-for': '127.0.0.1',
          'user-agent': 'test-agent'
        },
        body: { userId: targetUser.id }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await revokeSessionsHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(200);
      expect(data).toHaveProperty('message');
      expect(data.message).toContain(`All sessions revoked for user ${targetUser.username}`);

      // Verify sessions are revoked
      const revokedTokens = await prisma.refreshToken.findMany({
        where: { userId: targetUser.id, revoked: true }
      });
      expect(revokedTokens.length).toBeGreaterThan(0);
    });

    test('should require userId in request body', async () => {
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json'
        },
        body: {}
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await revokeSessionsHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(400);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('User ID is required');
    });

    test('should return 404 for non-existent user', async () => {
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json'
        },
        body: { userId: 'non-existent-id' }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      const response = await revokeSessionsHandler(req as NextRequest);
      const data = await response.json();

      expect(response.status).toBe(404);
      expect(data).toHaveProperty('error');
      expect(data.error).toBe('User not found');
    });

    test('should create audit log for session revocation', async () => {
      const { req } = createMocks({
        method: 'DELETE',
        headers: {
          'authorization': `Bearer ${adminToken}`,
          'content-type': 'application/json',
          'x-forwarded-for': '127.0.0.1',
          'user-agent': 'test-agent'
        },
        body: { userId: targetUser.id }
      });

      (req as any).user = { id: adminUser.id, username: adminUser.username, role: adminUser.role };

      await revokeSessionsHandler(req as NextRequest);

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_REVOKE_SESSIONS'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog?.details).toContain(`Admin ${adminUser.username} revoked all sessions for user ${targetUser.username}`);
      expect(auditLog?.ipAddress).toBe('127.0.0.1');
      expect(auditLog?.userAgent).toBe('test-agent');
    });
  });

  describe('Security and Authorization', () => {
    test('should deny all admin endpoints for regular users', async () => {
      const endpoints = [
        { handler: getUsersHandler, method: 'GET' },
        { handler: promoteUserHandler, method: 'PUT', params: { id: regularUser.id } },
        { handler: deleteUserHandler, method: 'DELETE', params: { id: regularUser.id } },
        { handler: revokeSessionsHandler, method: 'DELETE' }
      ];

      for (const endpoint of endpoints) {
        const { req } = createMocks({
          method: endpoint.method,
          headers: {
            'authorization': `Bearer ${regularToken}`,
            'content-type': 'application/json'
          },
          body: endpoint.method === 'DELETE' && endpoint.handler === revokeSessionsHandler 
            ? { userId: adminUser.id } 
            : endpoint.method === 'PUT' 
            ? { role: 'ADMIN' } 
            : undefined
        });

        (req as any).user = { id: regularUser.id, username: regularUser.username, role: regularUser.role };

        const response = endpoint.params 
          ? await endpoint.handler(req as NextRequest, { params: endpoint.params })
          : await endpoint.handler(req as NextRequest);
        
        const data = await response.json();

        expect(response.status).toBe(403);
        expect(data).toHaveProperty('error');
        expect(data.error).toContain('Admin access required');
      }
    });

    test('should deny all admin endpoints without authentication', async () => {
      const endpoints = [
        { handler: getUsersHandler, method: 'GET' },
        { handler: promoteUserHandler, method: 'PUT', params: { id: regularUser.id } },
        { handler: deleteUserHandler, method: 'DELETE', params: { id: regularUser.id } },
        { handler: revokeSessionsHandler, method: 'DELETE' }
      ];

      for (const endpoint of endpoints) {
        const { req } = createMocks({
          method: endpoint.method,
          headers: {
            'content-type': 'application/json'
          },
          body: endpoint.method === 'DELETE' && endpoint.handler === revokeSessionsHandler 
            ? { userId: adminUser.id } 
            : endpoint.method === 'PUT' 
            ? { role: 'ADMIN' } 
            : undefined
        });

        const response = endpoint.params 
          ? await endpoint.handler(req as NextRequest, { params: endpoint.params })
          : await endpoint.handler(req as NextRequest);
        
        const data = await response.json();

        expect(response.status).toBe(401);
        expect(data).toHaveProperty('error');
      }
    });
  });
});