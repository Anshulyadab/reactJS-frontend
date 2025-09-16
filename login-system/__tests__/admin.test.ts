import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { NextRequest } from 'next/server';
import { prisma } from '@/lib/prisma';
import bcrypt from 'bcrypt';
import jwt from 'jsonwebtoken';

// Import the route handlers
import { GET as getUsersHandler } from '@/app/api/admin/users/route';
import { PUT as promoteUserHandler } from '@/app/api/admin/users/[id]/promote/route';
import { DELETE as deleteUserHandler } from '@/app/api/admin/users/[id]/route';
import { GET as getSessionsHandler, DELETE as revokeSessionsHandler } from '@/app/api/admin/sessions/route';

describe('Admin API Tests', () => {
  let adminUser: any;
  let regularUser: any;
  let adminToken: string;
  let userToken: string;

  beforeEach(async () => {
    // Clean up database
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.passwordHistory.deleteMany();
    await prisma.user.deleteMany();

    // Create test users
    const hashedPassword = await bcrypt.hash('TestPassword123!', 10);
    
    adminUser = await prisma.user.create({
      data: {
        username: 'admin',
        email: 'admin@test.com',
        password: hashedPassword,
        role: 'ADMIN'
      }
    });

    regularUser = await prisma.user.create({
      data: {
        username: 'user',
        email: 'user@test.com',
        password: hashedPassword,
        role: 'USER'
      }
    });

    // Create tokens
    adminToken = jwt.sign(
      { userId: adminUser.id, username: adminUser.username, role: adminUser.role },
      process.env.JWT_SECRET!,
      { expiresIn: '1h' }
    );

    userToken = jwt.sign(
      { userId: regularUser.id, username: regularUser.username, role: regularUser.role },
      process.env.JWT_SECRET!,
      { expiresIn: '1h' }
    );
  });

  afterEach(async () => {
    // Clean up after each test
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.refreshToken.deleteMany();
    await prisma.passwordHistory.deleteMany();
    await prisma.user.deleteMany();
  });

  describe('GET /api/admin/users', () => {
    it('should return 403 for non-admin users', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/users', {
        headers: {
          'Authorization': `Bearer ${userToken}`
        }
      });

      const response = await getUsersHandler(request);
      expect(response.status).toBe(403);
    });

    it('should return user list for admin users', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/users', {
        headers: {
          'Authorization': `Bearer ${adminToken}`
        }
      });

      const response = await getUsersHandler(request);
      expect(response.status).toBe(200);
      
      const data = await response.json();
      expect(data.users).toHaveLength(2);
      expect(data.users.some((u: any) => u.username === 'admin')).toBe(true);
      expect(data.users.some((u: any) => u.username === 'user')).toBe(true);
    });

    it('should create audit log for admin user list access', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/users', {
        headers: {
          'Authorization': `Bearer ${adminToken}`
        }
      });

      await getUsersHandler(request);
      
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_LIST_USERS'
        }
      });
      
      expect(auditLog).toBeTruthy();
    });
  });

  describe('PUT /api/admin/users/[id]/promote', () => {
    it('should return 403 for non-admin users', async () => {
      const request = new NextRequest(`http://localhost:3000/api/admin/users/${regularUser.id}/promote`, {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${userToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ role: 'ADMIN' })
      });

      const response = await promoteUserHandler(request, { params: { id: regularUser.id } });
      expect(response.status).toBe(403);
    });

    it('should promote user to admin role', async () => {
      const request = new NextRequest(`http://localhost:3000/api/admin/users/${regularUser.id}/promote`, {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${adminToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ role: 'ADMIN' })
      });

      const response = await promoteUserHandler(request, { params: { id: regularUser.id } });
      expect(response.status).toBe(200);

      // Check if user role was updated
      const updatedUser = await prisma.user.findUnique({
        where: { id: regularUser.id }
      });
      expect(updatedUser?.role).toBe('ADMIN');
    });

    it('should create audit log for user promotion', async () => {
      const request = new NextRequest(`http://localhost:3000/api/admin/users/${regularUser.id}/promote`, {
        method: 'PUT',
        headers: {
          'Authorization': `Bearer ${adminToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ role: 'ADMIN' })
      });

      await promoteUserHandler(request, { params: { id: regularUser.id } });
      
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_PROMOTE_USER'
        }
      });
      
      expect(auditLog).toBeTruthy();
      const details = JSON.parse(auditLog!.details as string);
      expect(details.targetUserId).toBe(regularUser.id);
      expect(details.newRole).toBe('ADMIN');
    });
  });

  describe('DELETE /api/admin/users/[id]', () => {
    it('should return 403 for non-admin users', async () => {
      const request = new NextRequest(`http://localhost:3000/api/admin/users/${regularUser.id}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${userToken}`
        }
      });

      const response = await deleteUserHandler(request, { params: { id: regularUser.id } });
      expect(response.status).toBe(403);
    });

    it('should prevent admin from deleting themselves', async () => {
      const request = new NextRequest(`http://localhost:3000/api/admin/users/${adminUser.id}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${adminToken}`
        }
      });

      const response = await deleteUserHandler(request, { params: { id: adminUser.id } });
      expect(response.status).toBe(400);
      
      const data = await response.json();
      expect(data.error).toContain('cannot delete yourself');
    });

    it('should delete user successfully', async () => {
      const request = new NextRequest(`http://localhost:3000/api/admin/users/${regularUser.id}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${adminToken}`
        }
      });

      const response = await deleteUserHandler(request, { params: { id: regularUser.id } });
      expect(response.status).toBe(200);

      // Check if user was deleted
      const deletedUser = await prisma.user.findUnique({
        where: { id: regularUser.id }
      });
      expect(deletedUser).toBeNull();
    });

    it('should create audit log for user deletion', async () => {
      const request = new NextRequest(`http://localhost:3000/api/admin/users/${regularUser.id}`, {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${adminToken}`
        }
      });

      await deleteUserHandler(request, { params: { id: regularUser.id } });
      
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_DELETE_USER'
        }
      });
      
      expect(auditLog).toBeTruthy();
      const details = JSON.parse(auditLog!.details as string);
      expect(details.deletedUserId).toBe(regularUser.id);
      expect(details.deletedUsername).toBe('user');
    });
  });

  describe('GET /api/admin/sessions', () => {
    beforeEach(async () => {
      // Create test sessions
      await prisma.session.create({
        data: {
          userId: adminUser.id,
          jti: 'admin-session-1',
          userAgent: 'Test Browser',
          ipAddress: '127.0.0.1'
        }
      });

      await prisma.session.create({
        data: {
          userId: regularUser.id,
          jti: 'user-session-1',
          userAgent: 'Test Browser',
          ipAddress: '127.0.0.1'
        }
      });
    });

    it('should return 403 for non-admin users', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/sessions', {
        headers: {
          'Authorization': `Bearer ${userToken}`
        }
      });

      const response = await getSessionsHandler(request);
      expect(response.status).toBe(403);
    });

    it('should return all sessions for admin users', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/sessions', {
        headers: {
          'Authorization': `Bearer ${adminToken}`
        }
      });

      const response = await getSessionsHandler(request);
      expect(response.status).toBe(200);
      
      const data = await response.json();
      expect(data.sessions).toHaveLength(2);
    });
  });

  describe('DELETE /api/admin/sessions', () => {
    beforeEach(async () => {
      // Create test sessions
      await prisma.session.create({
        data: {
          userId: regularUser.id,
          jti: 'user-session-1',
          userAgent: 'Test Browser',
          ipAddress: '127.0.0.1'
        }
      });
    });

    it('should revoke all sessions for specified user', async () => {
      const request = new NextRequest('http://localhost:3000/api/admin/sessions', {
        method: 'DELETE',
        headers: {
          'Authorization': `Bearer ${adminToken}`,
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ userId: regularUser.id })
      });

      const response = await revokeSessionsHandler(request);
      expect(response.status).toBe(200);

      // Check if sessions were revoked
      const sessions = await prisma.session.findMany({
        where: { userId: regularUser.id }
      });
      expect(sessions.every(s => s.revoked)).toBe(true);
    });
  });
});