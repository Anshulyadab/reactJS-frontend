const request = require('supertest');
const { createServer } = require('http');
const { parse } = require('url');
const next = require('next');
const { PrismaClient } = require('@prisma/client');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');

const dev = process.env.NODE_ENV !== 'production';
const app = next({ dev });
const handle = app.getRequestHandler();

const prisma = new PrismaClient();

describe('Admin Management Tests', () => {
  let server;
  let adminUser;
  let regularUser;
  let adminToken;
  let userToken;
  let testUsers = [];

  beforeAll(async () => {
    await app.prepare();
    server = createServer((req, res) => {
      const parsedUrl = parse(req.url, true);
      handle(req, res, parsedUrl);
    });
    
    // Create admin user
    adminUser = await prisma.user.create({
      data: {
        username: 'adminuser',
        email: 'admin@test.com',
        password: await bcrypt.hash('AdminPassword123!', 12),
        role: 'ADMIN'
      }
    });

    // Create regular user
    regularUser = await prisma.user.create({
      data: {
        username: 'regularuser',
        email: 'regular@test.com',
        password: await bcrypt.hash('UserPassword123!', 12),
        role: 'USER'
      }
    });

    // Generate tokens
    adminToken = jwt.sign(
      { userId: adminUser.id, username: adminUser.username, role: adminUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );

    userToken = jwt.sign(
      { userId: regularUser.id, username: regularUser.username, role: regularUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );

    // Create additional test users for comprehensive testing
    for (let i = 1; i <= 3; i++) {
      const testUser = await prisma.user.create({
        data: {
          username: `testuser${i}`,
          email: `test${i}@test.com`,
          password: await bcrypt.hash('TestPassword123!', 12),
          role: 'USER',
          twoFactorEnabled: i === 1 // First user has 2FA enabled
        }
      });
      testUsers.push(testUser);
    }

    // Create some sessions for testing
    await prisma.session.create({
      data: {
        userId: adminUser.id,
        jti: 'admin-session-1',
        userAgent: 'Admin Browser',
        ipAddress: '192.168.1.100'
      }
    });

    await prisma.session.create({
      data: {
        userId: regularUser.id,
        jti: 'user-session-1',
        userAgent: 'User Browser',
        ipAddress: '192.168.1.101'
      }
    });
  });

  afterAll(async () => {
    // Cleanup
    await prisma.session.deleteMany({});
    await prisma.auditLog.deleteMany({});
    await prisma.user.deleteMany({
      where: {
        id: { in: [adminUser.id, regularUser.id, ...testUsers.map(u => u.id)] }
      }
    });
    await prisma.$disconnect();
    server.close();
  });

  describe('GET /api/admin/users', () => {
    test('should return user list with correct JSON structure for admin', async () => {
      const res = await request(server)
        .get('/api/admin/users')
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('users');
      expect(res.body).toHaveProperty('total');

      // Data type validation
      expect(Array.isArray(res.body.users)).toBe(true);
      expect(typeof res.body.total).toBe('number');
      expect(res.body.users.length).toBeGreaterThan(0);
      expect(res.body.total).toBe(res.body.users.length);

      // User object structure validation
      const user = res.body.users[0];
      expect(user).toHaveProperty('id');
      expect(user).toHaveProperty('username');
      expect(user).toHaveProperty('email');
      expect(user).toHaveProperty('role');
      expect(user).toHaveProperty('name');
      expect(user).toHaveProperty('twoFactorEnabled');
      expect(user).toHaveProperty('createdAt');
      expect(user).toHaveProperty('updatedAt');
      expect(user).toHaveProperty('_count');

      // Data type validation for user fields
      expect(typeof user.id).toBe('string');
      expect(typeof user.username).toBe('string');
      expect(typeof user.email).toBe('string');
      expect(['USER', 'ADMIN']).toContain(user.role);
      expect(typeof user.twoFactorEnabled).toBe('boolean');
      expect(typeof user.createdAt).toBe('string');
      expect(typeof user.updatedAt).toBe('string');

      // Count object validation
      expect(user._count).toHaveProperty('sessions');
      expect(user._count).toHaveProperty('refreshTokens');
      expect(typeof user._count.sessions).toBe('number');
      expect(typeof user._count.refreshTokens).toBe('number');

      // Verify test users are included
      const usernames = res.body.users.map(u => u.username);
      expect(usernames).toContain('adminuser');
      expect(usernames).toContain('regularuser');
      expect(usernames).toContain('testuser1');

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should create audit log for user list access', async () => {
      await request(server)
        .get('/api/admin/users')
        .set('Authorization', `Bearer ${adminToken}`);

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_LIST_USERS'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toContain(`Admin ${adminUser.username} listed all users`);
      expect(auditLog.ipAddress).toBeTruthy();
      expect(auditLog.userAgent).toBeTruthy();
    });

    test('should return 403 for regular user', async () => {
      const res = await request(server)
        .get('/api/admin/users')
        .set('Authorization', `Bearer ${userToken}`)
        .expect(403);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toContain('Admin access required');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .get('/api/admin/users')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should return 401 with invalid token', async () => {
      const res = await request(server)
        .get('/api/admin/users')
        .set('Authorization', 'Bearer invalid-token')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should order users by creation date descending', async () => {
      const res = await request(server)
        .get('/api/admin/users')
        .set('Authorization', `Bearer ${adminToken}`);

      const users = res.body.users;
      for (let i = 1; i < users.length; i++) {
        const prevDate = new Date(users[i - 1].createdAt);
        const currDate = new Date(users[i].createdAt);
        expect(prevDate.getTime()).toBeGreaterThanOrEqual(currDate.getTime());
      }
    });
  });

  describe('PUT /api/admin/users/:id/promote', () => {
    let targetUser;

    beforeEach(async () => {
      // Create a fresh user for promotion tests
      targetUser = await prisma.user.create({
        data: {
          username: 'promoteme',
          email: 'promote@test.com',
          password: await bcrypt.hash('PromotePassword123!', 12),
          role: 'USER'
        }
      });
    });

    afterEach(async () => {
      // Cleanup
      if (targetUser) {
        await prisma.user.delete({ where: { id: targetUser.id } }).catch(() => {});
      }
    });

    test('should promote user to admin with correct JSON structure', async () => {
      const res = await request(server)
        .put(`/api/admin/users/${targetUser.id}/promote`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'ADMIN' })
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('success');
      expect(res.body).toHaveProperty('user');
      expect(res.body).toHaveProperty('message');

      // Data validation
      expect(res.body.success).toBe(true);
      expect(typeof res.body.message).toBe('string');

      // User object validation
      const user = res.body.user;
      expect(user).toHaveProperty('id');
      expect(user).toHaveProperty('username');
      expect(user).toHaveProperty('email');
      expect(user).toHaveProperty('role');
      expect(user).toHaveProperty('updatedAt');

      expect(user.id).toBe(targetUser.id);
      expect(user.username).toBe(targetUser.username);
      expect(user.role).toBe('ADMIN');

      // Verify database update
      const updatedUser = await prisma.user.findUnique({
        where: { id: targetUser.id }
      });
      expect(updatedUser.role).toBe('ADMIN');

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should demote admin to user', async () => {
      // First promote to admin
      await prisma.user.update({
        where: { id: targetUser.id },
        data: { role: 'ADMIN' }
      });

      const res = await request(server)
        .put(`/api/admin/users/${targetUser.id}/promote`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'USER' })
        .expect(200);

      expect(res.body.success).toBe(true);
      expect(res.body.user.role).toBe('USER');

      // Verify database update
      const updatedUser = await prisma.user.findUnique({
        where: { id: targetUser.id }
      });
      expect(updatedUser.role).toBe('USER');
    });

    test('should create audit log for user promotion', async () => {
      await request(server)
        .put(`/api/admin/users/${targetUser.id}/promote`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'ADMIN' });

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_PROMOTE_USER'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toContain(`Admin ${adminUser.username} changed role of ${targetUser.username}`);
      expect(auditLog.details).toContain('from USER to ADMIN');
      expect(auditLog.ipAddress).toBeTruthy();
      expect(auditLog.userAgent).toBeTruthy();
    });

    test('should return 404 for non-existent user', async () => {
      const fakeId = '00000000-0000-0000-0000-000000000000';
      
      const res = await request(server)
        .put(`/api/admin/users/${fakeId}/promote`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'ADMIN' })
        .expect(404);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('User not found');
    });

    test('should return 400 for invalid role', async () => {
      const res = await request(server)
        .put(`/api/admin/users/${targetUser.id}/promote`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'INVALID_ROLE' })
        .expect(400);

      expect(res.body).toHaveProperty('error');
    });

    test('should return 400 when admin tries to demote themselves', async () => {
      const res = await request(server)
        .put(`/api/admin/users/${adminUser.id}/promote`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({ role: 'USER' })
        .expect(400);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('Cannot demote yourself from admin role');
    });

    test('should return 400 for missing role field', async () => {
      const res = await request(server)
        .put(`/api/admin/users/${targetUser.id}/promote`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send({})
        .expect(400);

      expect(res.body).toHaveProperty('error');
    });

    test('should return 403 for regular user', async () => {
      const res = await request(server)
        .put(`/api/admin/users/${targetUser.id}/promote`)
        .set('Authorization', `Bearer ${userToken}`)
        .send({ role: 'ADMIN' })
        .expect(403);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toContain('Admin access required');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .put(`/api/admin/users/${targetUser.id}/promote`)
        .send({ role: 'ADMIN' })
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });
  });

  describe('DELETE /api/admin/users/:id', () => {
    let targetUser;

    beforeEach(async () => {
      // Create a fresh user for deletion tests
      targetUser = await prisma.user.create({
        data: {
          username: 'deleteme',
          email: 'delete@test.com',
          password: await bcrypt.hash('DeletePassword123!', 12),
          role: 'USER'
        }
      });

      // Create some related data
      await prisma.session.create({
        data: {
          userId: targetUser.id,
          jti: 'delete-session-1',
          userAgent: 'Delete Browser',
          ipAddress: '192.168.1.200'
        }
      });
    });

    test('should delete user with correct JSON structure', async () => {
      const res = await request(server)
        .delete(`/api/admin/users/${targetUser.id}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('message');
      expect(typeof res.body.message).toBe('string');
      expect(res.body.message).toContain(`User ${targetUser.username} has been deleted successfully`);

      // Verify user is deleted from database
      const deletedUser = await prisma.user.findUnique({
        where: { id: targetUser.id }
      });
      expect(deletedUser).toBeNull();

      // Verify related sessions are also deleted (cascade)
      const deletedSessions = await prisma.session.findMany({
        where: { userId: targetUser.id }
      });
      expect(deletedSessions).toHaveLength(0);

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');

      // Mark as deleted to prevent cleanup issues
      targetUser = null;
    });

    test('should create audit log for user deletion', async () => {
      const username = targetUser.username;
      const role = targetUser.role;

      await request(server)
        .delete(`/api/admin/users/${targetUser.id}`)
        .set('Authorization', `Bearer ${adminToken}`);

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_DELETE_USER'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toContain(`Admin ${adminUser.username} deleted user ${username}`);
      expect(auditLog.details).toContain(`(${role})`);
      expect(auditLog.ipAddress).toBeTruthy();
      expect(auditLog.userAgent).toBeTruthy();

      targetUser = null; // Mark as deleted
    });

    test('should return 404 for non-existent user', async () => {
      const fakeId = '00000000-0000-0000-0000-000000000000';
      
      const res = await request(server)
        .delete(`/api/admin/users/${fakeId}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(404);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('User not found');
    });

    test('should return 400 when admin tries to delete themselves', async () => {
      const res = await request(server)
        .delete(`/api/admin/users/${adminUser.id}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(400);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('Cannot delete your own account');
    });

    test('should return 403 for regular user', async () => {
      const res = await request(server)
        .delete(`/api/admin/users/${targetUser.id}`)
        .set('Authorization', `Bearer ${userToken}`)
        .expect(403);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toContain('Admin access required');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .delete(`/api/admin/users/${targetUser.id}`)
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    afterEach(async () => {
      // Cleanup if user wasn't deleted in test
      if (targetUser) {
        await prisma.session.deleteMany({ where: { userId: targetUser.id } });
        await prisma.user.delete({ where: { id: targetUser.id } }).catch(() => {});
      }
    });
  });

  describe('GET /api/admin/stats', () => {
    test('should return admin statistics with correct JSON structure', async () => {
      const res = await request(server)
        .get('/api/admin/stats')
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('stats');
      expect(res.body).toHaveProperty('recentActivity');

      // Stats object validation
      const stats = res.body.stats;
      expect(stats).toHaveProperty('totalUsers');
      expect(stats).toHaveProperty('activeUsers');
      expect(stats).toHaveProperty('totalAuditLogs');

      // Data type validation
      expect(typeof stats.totalUsers).toBe('number');
      expect(typeof stats.activeUsers).toBe('number');
      expect(typeof stats.totalAuditLogs).toBe('number');

      // Logical validation
      expect(stats.totalUsers).toBeGreaterThan(0);
      expect(stats.activeUsers).toBeGreaterThanOrEqual(0);
      expect(stats.activeUsers).toBeLessThanOrEqual(stats.totalUsers);
      expect(stats.totalAuditLogs).toBeGreaterThanOrEqual(0);

      // Recent activity validation
      expect(Array.isArray(res.body.recentActivity)).toBe(true);
      expect(res.body.recentActivity.length).toBeLessThanOrEqual(10);

      if (res.body.recentActivity.length > 0) {
        const activity = res.body.recentActivity[0];
        expect(activity).toHaveProperty('id');
        expect(activity).toHaveProperty('action');
        expect(activity).toHaveProperty('details');
        expect(activity).toHaveProperty('createdAt');
        expect(activity).toHaveProperty('user');

        // User object in activity
        if (activity.user) {
          expect(activity.user).toHaveProperty('username');
          expect(activity.user).toHaveProperty('email');
        }
      }

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should return 403 for regular user', async () => {
      const res = await request(server)
        .get('/api/admin/stats')
        .set('Authorization', `Bearer ${userToken}`)
        .expect(403);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('Forbidden');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .get('/api/admin/stats')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should order recent activity by creation date descending', async () => {
      const res = await request(server)
        .get('/api/admin/stats')
        .set('Authorization', `Bearer ${adminToken}`);

      const activities = res.body.recentActivity;
      for (let i = 1; i < activities.length; i++) {
        const prevDate = new Date(activities[i - 1].createdAt);
        const currDate = new Date(activities[i].createdAt);
        expect(prevDate.getTime()).toBeGreaterThanOrEqual(currDate.getTime());
      }
    });
  });

  describe('GET /api/admin/sessions', () => {
    beforeEach(async () => {
      // Create additional test sessions
      await prisma.session.create({
        data: {
          userId: testUsers[0].id,
          jti: 'test-session-1',
          userAgent: 'Test Browser 1',
          ipAddress: '192.168.1.150'
        }
      });

      await prisma.session.create({
        data: {
          userId: testUsers[1].id,
          jti: 'test-session-2',
          userAgent: 'Test Browser 2',
          ipAddress: '192.168.1.151',
          revoked: true,
          revokedAt: new Date()
        }
      });
    });

    test('should return all sessions with correct JSON structure', async () => {
      const res = await request(server)
        .get('/api/admin/sessions')
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('sessions');
      expect(res.body).toHaveProperty('total');

      // Data validation
      expect(Array.isArray(res.body.sessions)).toBe(true);
      expect(typeof res.body.total).toBe('number');
      expect(res.body.sessions.length).toBeGreaterThan(0);
      expect(res.body.total).toBe(res.body.sessions.length);

      // Session object validation
      const session = res.body.sessions[0];
      expect(session).toHaveProperty('id');
      expect(session).toHaveProperty('userId');
      expect(session).toHaveProperty('jti');
      expect(session).toHaveProperty('userAgent');
      expect(session).toHaveProperty('ipAddress');
      expect(session).toHaveProperty('revoked');
      expect(session).toHaveProperty('createdAt');
      expect(session).toHaveProperty('lastSeen');
      expect(session).toHaveProperty('user');

      // Data type validation
      expect(typeof session.id).toBe('string');
      expect(typeof session.userId).toBe('string');
      expect(typeof session.jti).toBe('string');
      expect(typeof session.userAgent).toBe('string');
      expect(typeof session.ipAddress).toBe('string');
      expect(typeof session.revoked).toBe('boolean');
      expect(typeof session.createdAt).toBe('string');

      // User object validation
      expect(session.user).toHaveProperty('username');
      expect(session.user).toHaveProperty('email');
      expect(session.user).toHaveProperty('role');

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should include both active and revoked sessions', async () => {
      const res = await request(server)
        .get('/api/admin/sessions')
        .set('Authorization', `Bearer ${adminToken}`);

      const sessions = res.body.sessions;
      const activeSessions = sessions.filter(s => !s.revoked);
      const revokedSessions = sessions.filter(s => s.revoked);

      expect(activeSessions.length).toBeGreaterThan(0);
      expect(revokedSessions.length).toBeGreaterThan(0);

      // Verify revoked sessions have revokedAt timestamp
      revokedSessions.forEach(session => {
        expect(session.revokedAt).toBeTruthy();
        expect(typeof session.revokedAt).toBe('string');
      });
    });

    test('should return 403 for regular user', async () => {
      const res = await request(server)
        .get('/api/admin/sessions')
        .set('Authorization', `Bearer ${userToken}`)
        .expect(403);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toContain('Admin access required');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .get('/api/admin/sessions')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });
  });

  describe('DELETE /api/admin/sessions', () => {
    let targetUser;
    let targetSessions = [];

    beforeEach(async () => {
      // Create user with multiple sessions
      targetUser = await prisma.user.create({
        data: {
          username: 'sessionuser',
          email: 'sessions@test.com',
          password: await bcrypt.hash('SessionPassword123!', 12),
          role: 'USER'
        }
      });

      // Create multiple sessions for the user
      for (let i = 1; i <= 3; i++) {
        const session = await prisma.session.create({
          data: {
            userId: targetUser.id,
            jti: `session-${i}-${Date.now()}`,
            userAgent: `Browser ${i}`,
            ipAddress: `192.168.1.${200 + i}`
          }
        });
        targetSessions.push(session);
      }
    });

    afterEach(async () => {
      // Cleanup
      if (targetUser) {
        await prisma.session.deleteMany({ where: { userId: targetUser.id } });
        await prisma.user.delete({ where: { id: targetUser.id } }).catch(() => {});
      }
      targetSessions = [];
    });

    test('should revoke all user sessions with correct JSON structure', async () => {
      const res = await request(server)
        .delete(`/api/admin/sessions?userId=${targetUser.id}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('success');
      expect(res.body).toHaveProperty('message');
      expect(res.body).toHaveProperty('revokedCount');

      // Data validation
      expect(res.body.success).toBe(true);
      expect(typeof res.body.message).toBe('string');
      expect(typeof res.body.revokedCount).toBe('number');
      expect(res.body.revokedCount).toBe(3); // Should match created sessions

      // Verify sessions are revoked in database
      const revokedSessions = await prisma.session.findMany({
        where: { userId: targetUser.id }
      });

      revokedSessions.forEach(session => {
        expect(session.revoked).toBe(true);
        expect(session.revokedAt).toBeTruthy();
      });

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should create audit log for session revocation', async () => {
      await request(server)
        .delete(`/api/admin/sessions?userId=${targetUser.id}`)
        .set('Authorization', `Bearer ${adminToken}`);

      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'ADMIN_REVOKE_USER_SESSIONS'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toContain(`Admin ${adminUser.username} revoked`);
      expect(auditLog.details).toContain(`sessions for user ${targetUser.username}`);
      expect(auditLog.ipAddress).toBeTruthy();
      expect(auditLog.userAgent).toBeTruthy();
    });

    test('should return 400 without userId parameter', async () => {
      const res = await request(server)
        .delete('/api/admin/sessions')
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(400);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('userId parameter is required');
    });

    test('should return 404 for non-existent user', async () => {
      const fakeId = '00000000-0000-0000-0000-000000000000';
      
      const res = await request(server)
        .delete(`/api/admin/sessions?userId=${fakeId}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(404);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('User not found');
    });

    test('should handle user with no active sessions', async () => {
      // Revoke all sessions first
      await prisma.session.updateMany({
        where: { userId: targetUser.id },
        data: { revoked: true, revokedAt: new Date() }
      });

      const res = await request(server)
        .delete(`/api/admin/sessions?userId=${targetUser.id}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(200);

      expect(res.body.success).toBe(true);
      expect(res.body.revokedCount).toBe(0);
    });

    test('should return 403 for regular user', async () => {
      const res = await request(server)
        .delete(`/api/admin/sessions?userId=${targetUser.id}`)
        .set('Authorization', `Bearer ${userToken}`)
        .expect(403);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toContain('Admin access required');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .delete(`/api/admin/sessions?userId=${targetUser.id}`)
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });
  });

  describe('Admin Security and Edge Cases', () => {
    test('should include proper security headers in all admin responses', async () => {
      const endpoints = [
        { method: 'get', path: '/api/admin/users' },
        { method: 'get', path: '/api/admin/stats' },
        { method: 'get', path: '/api/admin/sessions' }
      ];

      for (const endpoint of endpoints) {
        const res = await request(server)
          [endpoint.method](endpoint.path)
          .set('Authorization', `Bearer ${adminToken}`);

        expect(res.headers['x-content-type-options']).toBe('nosniff');
        expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
        expect(res.headers['content-type']).toContain('application/json');
      }
    });

    test('should handle malformed user IDs gracefully', async () => {
      const malformedIds = ['invalid-id', '123', '', 'null', 'undefined'];

      for (const id of malformedIds) {
        const res = await request(server)
          .delete(`/api/admin/users/${id}`)
          .set('Authorization', `Bearer ${adminToken}`);

        expect([400, 404, 500]).toContain(res.status);
        expect(res.body).toHaveProperty('error');
      }
    });

    test('should validate admin token expiration', async () => {
      // Create expired token
      const expiredToken = jwt.sign(
        { userId: adminUser.id, username: adminUser.username, role: adminUser.role },
        process.env.JWT_SECRET || 'test-secret',
        { expiresIn: '-1h' } // Expired 1 hour ago
      );

      const res = await request(server)
        .get('/api/admin/users')
        .set('Authorization', `Bearer ${expiredToken}`)
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should handle concurrent admin operations', async () => {
      // Create multiple users for concurrent operations
      const users = [];
      for (let i = 0; i < 3; i++) {
        const user = await prisma.user.create({
          data: {
            username: `concurrent${i}`,
            email: `concurrent${i}@test.com`,
            password: await bcrypt.hash('ConcurrentPassword123!', 12),
            role: 'USER'
          }
        });
        users.push(user);
      }

      // Perform concurrent promotions
      const promises = users.map(user =>
        request(server)
          .put(`/api/admin/users/${user.id}/promote`)
          .set('Authorization', `Bearer ${adminToken}`)
          .send({ role: 'ADMIN' })
      );

      const results = await Promise.all(promises);
      
      // All should succeed
      results.forEach(res => {
        expect(res.status).toBe(200);
        expect(res.body.success).toBe(true);
      });

      // Cleanup
      await prisma.user.deleteMany({
        where: { id: { in: users.map(u => u.id) } }
      });
    });

    test('should maintain audit log integrity during failures', async () => {
      const initialLogCount = await prisma.auditLog.count();

      // Attempt operation that should fail
      await request(server)
        .delete('/api/admin/users/invalid-id')
        .set('Authorization', `Bearer ${adminToken}`);

      // Audit log count should remain the same (no log for failed operation)
      const finalLogCount = await prisma.auditLog.count();
      expect(finalLogCount).toBe(initialLogCount);
    });
  });
});