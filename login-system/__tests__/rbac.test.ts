import { describe, it, expect, beforeEach, afterAll } from '@jest/globals';
import { PrismaClient } from '@prisma/client';
import { NextRequest } from 'next/server';
import jwt from 'jsonwebtoken';
import { authenticate, AuthRequest } from '../src/middleware/auth';
import { createMocks } from 'node-mocks-http';

const prisma = new PrismaClient();

describe('🛡️ Role-Based Access Control Tests', () => {
  let adminUserId: string;
  let regularUserId: string;
  let adminToken: string;
  let userToken: string;

  beforeEach(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.user.deleteMany();

    // Create admin user
    const adminUser = await prisma.user.create({
      data: {
        username: 'admin',
        email: 'admin@example.com',
        password: 'hashedpassword',
        role: 'ADMIN'
      }
    });
    adminUserId = adminUser.id;

    // Create regular user
    const regularUser = await prisma.user.create({
      data: {
        username: 'user',
        email: 'user@example.com',
        password: 'hashedpassword',
        role: 'USER'
      }
    });
    regularUserId = regularUser.id;

    // Create admin token
    adminToken = jwt.sign(
      { id: adminUserId, username: 'admin', role: 'ADMIN' },
      process.env.JWT_SECRET!,
      { expiresIn: '15m' }
    );

    // Create user token
    userToken = jwt.sign(
      { id: regularUserId, username: 'user', role: 'USER' },
      process.env.JWT_SECRET!,
      { expiresIn: '15m' }
    );
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('Admin Access Control', () => {
    it('RBAC-001: Admin should have access to admin-only resources', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/users', {
        headers: {
          'Authorization': `Bearer ${adminToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).toBeNull(); // Authentication successful
      expect(request.user).toBeDefined();
      expect(request.user?.role).toBe('ADMIN');
      expect(request.user?.username).toBe('admin');
    });

    it('RBAC-002: Admin should have access to user resources', async () => {
      const request = new NextRequest('http://localhost:3000/api/user/profile', {
        headers: {
          'Authorization': `Bearer ${adminToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).toBeNull(); // Authentication successful
      expect(request.user).toBeDefined();
      expect(request.user?.role).toBe('ADMIN');
    });

    it('RBAC-003: Admin token should contain correct role claim', async () => {
      const decoded = jwt.verify(adminToken, process.env.JWT_SECRET!) as any;
      
      expect(decoded.role).toBe('ADMIN');
      expect(decoded.username).toBe('admin');
      expect(decoded.id).toBe(adminUserId);
    });
  });

  describe('User Access Control', () => {
    it('RBAC-004: Regular user should have access to user resources', async () => {
      const request = new NextRequest('http://localhost:3000/api/user/profile', {
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).toBeNull(); // Authentication successful
      expect(request.user).toBeDefined();
      expect(request.user?.role).toBe('USER');
      expect(request.user?.username).toBe('user');
    });

    it('RBAC-005: User token should contain correct role claim', async () => {
      const decoded = jwt.verify(userToken, process.env.JWT_SECRET!) as any;
      
      expect(decoded.role).toBe('USER');
      expect(decoded.username).toBe('user');
      expect(decoded.id).toBe(regularUserId);
    });

    it('RBAC-006: User should be authenticated but role enforcement is handled by route handlers', async () => {
      // Note: The authenticate middleware only validates tokens and sets user info
      // Role-based access control is typically enforced at the route handler level
      const request = new NextRequest('http://localhost:3000/api/admin/users', {
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      // Authentication should succeed (middleware doesn't enforce RBAC)
      expect(response).toBeNull();
      expect(request.user).toBeDefined();
      expect(request.user?.role).toBe('USER');
      
      // The route handler would then check if user.role === 'ADMIN' and return 403 if not
    });
  });

  describe('Role Validation', () => {
    it('RBAC-007: Should handle invalid role in token gracefully', async () => {
      const invalidRoleToken = jwt.sign(
        { id: regularUserId, username: 'user', role: 'INVALID_ROLE' },
        process.env.JWT_SECRET!,
        { expiresIn: '15m' }
      );

      const request = new NextRequest('http://localhost:3000/api/user/profile', {
        headers: {
          'Authorization': `Bearer ${invalidRoleToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      // Authentication should still succeed (role validation is at route level)
      expect(response).toBeNull();
      expect(request.user).toBeDefined();
      expect(request.user?.role).toBe('USER'); // Database role takes precedence
    });

    it('RBAC-008: Should validate user exists and role matches database', async () => {
      // Update user role in database
      await prisma.user.update({
        where: { id: regularUserId },
        data: { role: 'ADMIN' }
      });

      const request = new NextRequest('http://localhost:3000/api/user/profile', {
        headers: {
          'Authorization': `Bearer ${userToken}`, // Token still has USER role
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const response = await authenticate(request);

      expect(response).toBeNull();
      expect(request.user).toBeDefined();
      expect(request.user?.role).toBe('ADMIN'); // Should reflect current database role
    });
  });

  describe('Permission Scenarios', () => {
    it('RBAC-009: Should demonstrate typical admin-only check pattern', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/users', {
        headers: {
          'Authorization': `Bearer ${adminToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const authResponse = await authenticate(request);
      expect(authResponse).toBeNull(); // Authentication passed

      // Simulate route-level RBAC check
      const isAdmin = request.user?.role === 'ADMIN';
      expect(isAdmin).toBe(true);

      // In a real route handler, you would do:
      // if (!isAdmin) {
      //   return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
      // }
    });

    it('RBAC-010: Should demonstrate user access denied to admin resources', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/users', {
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const authResponse = await authenticate(request);
      expect(authResponse).toBeNull(); // Authentication passed

      // Simulate route-level RBAC check
      const isAdmin = request.user?.role === 'ADMIN';
      expect(isAdmin).toBe(false);

      // In a real route handler, this would return 403:
      // if (!isAdmin) {
      //   return NextResponse.json({ error: 'Forbidden' }, { status: 403 });
      // }
    });
  });

  describe('Multi-Role Scenarios', () => {
    it('RBAC-011: Should handle role hierarchy (admin can access user resources)', async () => {
      const adminRequest = new NextRequest('http://localhost:3000/api/user/profile', {
        headers: {
          'Authorization': `Bearer ${adminToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const authResponse = await authenticate(adminRequest);
      expect(authResponse).toBeNull();

      // Simulate role hierarchy check
      const canAccessUserResources = ['ADMIN', 'USER'].includes(adminRequest.user?.role || '');
      expect(canAccessUserResources).toBe(true);
    });

    it('RBAC-012: Should validate role-based resource ownership', async () => {
      const userRequest = new NextRequest('http://localhost:3000/api/user/profile', {
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        }
      }) as AuthRequest;

      const authResponse = await authenticate(userRequest);
      expect(authResponse).toBeNull();

      // Simulate resource ownership check
      const requestedUserId = regularUserId; // Would come from request params
      const isOwnerOrAdmin = userRequest.user?.id === requestedUserId || userRequest.user?.role === 'ADMIN';
      expect(isOwnerOrAdmin).toBe(true);
    });
  });

  afterAll(async () => {
    await prisma.user.deleteMany({
      where: {
        email: {
          in: ['admin@example.com', 'user@example.com']
        }
      }
    });
    await prisma.$disconnect();
  });

  describe('User Profile Access', () => {
    it('should allow users to access their own profile', async () => {
      const mockRequest = {
        headers: {
          get: (name: string) => {
            if (name.toLowerCase() === 'authorization') {
              return `Bearer ${userToken}`;
            }
            return null;
          }
        }
      } as AuthRequest;

      const authResponse = await authenticate(mockRequest);
      expect(authResponse).toBeNull();
      expect(mockRequest.user?.username).toBe('user');
      expect(mockRequest.user?.role).toBe('USER');
    });
  });

  describe('Admin Stats Access', () => {
    it('should deny access to stats for regular users', async () => {
      const mockRequest = {
        headers: {
          get: (name: string) => {
            if (name.toLowerCase() === 'authorization') {
              return `Bearer ${userToken}`;
            }
            return null;
          }
        }
      } as AuthRequest;

      const authResponse = await authenticate(mockRequest);
      expect(authResponse).toBeNull();
      
      // Simulate role check for admin-only resource
      const hasAdminAccess = mockRequest.user?.role === 'ADMIN';
      expect(hasAdminAccess).toBe(false);
    });

    it('should allow admins to access stats', async () => {
      const mockRequest = {
        headers: {
          get: (name: string) => {
            if (name.toLowerCase() === 'authorization') {
              return `Bearer ${adminToken}`;
            }
            return null;
          }
        }
      } as AuthRequest;

      const authResponse = await authenticate(mockRequest);
      expect(authResponse).toBeNull();
      
      // Simulate role check for admin-only resource
      const hasAdminAccess = mockRequest.user?.role === 'ADMIN';
      expect(hasAdminAccess).toBe(true);
    });
  });
});
