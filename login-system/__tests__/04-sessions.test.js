const request = require('supertest');
const { createServer } = require('http');
const { parse } = require('url');
const next = require('next');
const { PrismaClient } = require('@prisma/client');
const jwt = require('jsonwebtoken');

const dev = process.env.NODE_ENV !== 'production';
const app = next({ dev });
const handle = app.getRequestHandler();

const prisma = new PrismaClient();

describe('Sessions Management Tests', () => {
  let server;
  let testUser;
  let accessToken;
  let sessionIds = [];

  beforeAll(async () => {
    await app.prepare();
    server = createServer((req, res) => {
      const parsedUrl = parse(req.url, true);
      handle(req, res, parsedUrl);
    });
    
    // Create test user
    testUser = await prisma.user.create({
      data: {
        username: 'sessiontester',
        email: 'session@test.com',
        password: '$2b$10$hashedpassword',
        role: 'USER'
      }
    });

    // Generate access token
    accessToken = jwt.sign(
      { userId: testUser.id, username: testUser.username, role: testUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );

    // Create test sessions
    const session1 = await prisma.session.create({
      data: {
        userId: testUser.id,
        jti: 'session-1-jti',
        ipAddress: '192.168.1.100',
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        lastSeen: new Date(),
        revoked: false
      }
    });

    const session2 = await prisma.session.create({
      data: {
        userId: testUser.id,
        jti: 'session-2-jti',
        ipAddress: '192.168.1.101',
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
        lastSeen: new Date(Date.now() - 3600000), // 1 hour ago
        revoked: false
      }
    });

    const session3 = await prisma.session.create({
      data: {
        userId: testUser.id,
        jti: 'session-3-jti',
        ipAddress: '10.0.0.50',
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 15_0 like Mac OS X) AppleWebKit/605.1.15',
        lastSeen: new Date(Date.now() - 7200000), // 2 hours ago
        revoked: false
      }
    });

    sessionIds = [session1.id, session2.id, session3.id];
  });

  afterAll(async () => {
    // Cleanup
    await prisma.session.deleteMany({ where: { userId: testUser.id } });
    await prisma.auditLog.deleteMany({ where: { userId: testUser.id } });
    await prisma.user.delete({ where: { id: testUser.id } });
    await prisma.$disconnect();
    server.close();
  });

  describe('GET /api/sessions', () => {
    test('should return all active sessions with correct JSON structure', async () => {
      const res = await request(server)
        .get('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('sessions');
      expect(Array.isArray(res.body.sessions)).toBe(true);
      expect(res.body.sessions.length).toBeGreaterThan(0);

      // Validate session object structure
      const session = res.body.sessions[0];
      expect(session).toHaveProperty('id');
      expect(session).toHaveProperty('ipAddress');
      expect(session).toHaveProperty('userAgent');
      expect(session).toHaveProperty('lastSeen');
      expect(session).toHaveProperty('revoked');
      expect(session).toHaveProperty('createdAt');

      // Data type validation
      expect(typeof session.id).toBe('string');
      expect(typeof session.ipAddress).toBe('string');
      expect(typeof session.userAgent).toBe('string');
      expect(typeof session.revoked).toBe('boolean');
      expect(session.revoked).toBe(false); // Should only return active sessions

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should include IP address and user agent details', async () => {
      const res = await request(server)
        .get('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      const sessions = res.body.sessions;
      
      // Find sessions by user agent patterns
      const windowsSession = sessions.find(s => s.userAgent.includes('Windows'));
      const macSession = sessions.find(s => s.userAgent.includes('Macintosh'));
      const iphoneSession = sessions.find(s => s.userAgent.includes('iPhone'));

      expect(windowsSession).toBeTruthy();
      expect(macSession).toBeTruthy();
      expect(iphoneSession).toBeTruthy();

      expect(windowsSession.ipAddress).toBe('192.168.1.100');
      expect(macSession.ipAddress).toBe('192.168.1.101');
      expect(iphoneSession.ipAddress).toBe('10.0.0.50');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .get('/api/sessions')
        .expect(401);

      expect(res.body).toHaveProperty('error');
      expect(typeof res.body.error).toBe('string');
    });

    test('should return 401 with invalid token', async () => {
      const res = await request(server)
        .get('/api/sessions')
        .set('Authorization', 'Bearer invalid-token')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should only return sessions for authenticated user', async () => {
      // Create another user with sessions
      const otherUser = await prisma.user.create({
        data: {
          username: 'otheruser',
          email: 'other@test.com',
          password: '$2b$10$hashedpassword',
          role: 'USER'
        }
      });

      await prisma.session.create({
        data: {
          userId: otherUser.id,
          jti: 'other-session-jti',
          ipAddress: '192.168.1.200',
          userAgent: 'Other User Agent',
          lastSeen: new Date(),
          revoked: false
        }
      });

      const res = await request(server)
        .get('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      // Should only see own sessions
      const sessions = res.body.sessions;
      expect(sessions.every(s => s.userAgent !== 'Other User Agent')).toBe(true);

      // Cleanup
      await prisma.session.deleteMany({ where: { userId: otherUser.id } });
      await prisma.user.delete({ where: { id: otherUser.id } });
    });
  });

  describe('DELETE /api/sessions/:id', () => {
    test('should revoke specific session with correct JSON response', async () => {
      const sessionToRevoke = sessionIds[0];

      const res = await request(server)
        .delete(`/api/sessions/${sessionToRevoke}`)
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('message');
      expect(typeof res.body.message).toBe('string');
      expect(res.body.message).toContain('revoked successfully');

      // Verify session is marked as revoked in database
      const revokedSession = await prisma.session.findUnique({
        where: { id: sessionToRevoke }
      });
      expect(revokedSession.revoked).toBe(true);
      expect(revokedSession.revokedAt).toBeTruthy();

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should return 404 for non-existent session', async () => {
      const nonExistentId = 'non-existent-session-id';

      const res = await request(server)
        .delete(`/api/sessions/${nonExistentId}`)
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(404);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('Session not found');
    });

    test('should return 404 for already revoked session', async () => {
      // First revoke the session
      await prisma.session.update({
        where: { id: sessionIds[1] },
        data: { revoked: true, revokedAt: new Date() }
      });

      const res = await request(server)
        .delete(`/api/sessions/${sessionIds[1]}`)
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(404);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('Session not found');
    });

    test('should create audit log for session revocation', async () => {
      const sessionToRevoke = sessionIds[2];

      await request(server)
        .delete(`/api/sessions/${sessionToRevoke}`)
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      // Check audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'SESSION_REVOKED',
          details: { contains: sessionToRevoke }
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.ipAddress).toBeTruthy();
      expect(auditLog.userAgent).toBeTruthy();
    });

    test('should return 404 when trying to revoke another user\'s session', async () => {
      // Create another user with a session
      const otherUser = await prisma.user.create({
        data: {
          username: 'sessionother',
          email: 'sessionother@test.com',
          password: '$2b$10$hashedpassword',
          role: 'USER'
        }
      });

      const otherSession = await prisma.session.create({
        data: {
          userId: otherUser.id,
          jti: 'other-session-jti',
          ipAddress: '192.168.1.200',
          userAgent: 'Other User Agent',
          lastSeen: new Date(),
          revoked: false
        }
      });

      const res = await request(server)
        .delete(`/api/sessions/${otherSession.id}`)
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(404);

      expect(res.body.error).toBe('Session not found');

      // Verify other user's session is not revoked
      const unchangedSession = await prisma.session.findUnique({
        where: { id: otherSession.id }
      });
      expect(unchangedSession.revoked).toBe(false);

      // Cleanup
      await prisma.session.delete({ where: { id: otherSession.id } });
      await prisma.user.delete({ where: { id: otherUser.id } });
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .delete(`/api/sessions/${sessionIds[0]}`)
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });
  });

  describe('DELETE /api/sessions', () => {
    beforeEach(async () => {
      // Reset sessions to active state for bulk revocation tests
      await prisma.session.updateMany({
        where: { userId: testUser.id },
        data: { revoked: false, revokedAt: null }
      });
    });

    test('should revoke all sessions with correct JSON response', async () => {
      const res = await request(server)
        .delete('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('message');
      expect(res.body).toHaveProperty('revokedCount');
      expect(typeof res.body.message).toBe('string');
      expect(typeof res.body.revokedCount).toBe('number');
      expect(res.body.message).toContain('revoked');
      expect(res.body.revokedCount).toBeGreaterThan(0);

      // Verify all sessions are marked as revoked in database
      const allSessions = await prisma.session.findMany({
        where: { userId: testUser.id }
      });
      expect(allSessions.every(s => s.revoked)).toBe(true);

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should create audit log for bulk session revocation', async () => {
      const res = await request(server)
        .delete('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      // Check audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'ALL_SESSIONS_REVOKED'
        }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toContain(res.body.revokedCount.toString());
      expect(auditLog.ipAddress).toBeTruthy();
      expect(auditLog.userAgent).toBeTruthy();
    });

    test('should handle case with no active sessions', async () => {
      // First revoke all sessions
      await prisma.session.updateMany({
        where: { userId: testUser.id },
        data: { revoked: true }
      });

      const res = await request(server)
        .delete('/api/sessions')
        .set('Authorization', `Bearer ${accessToken}`)
        .expect(200);

      expect(res.body.revokedCount).toBe(0);
      expect(res.body.message).toContain('0 sessions');
    });

    test('should return 401 without authentication', async () => {
      const res = await request(server)
        .delete('/api/sessions')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should return 401 with invalid token', async () => {
      const res = await request(server)
        .delete('/api/sessions')
        .set('Authorization', 'Bearer invalid-token')
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });
  });

  describe('Session Security and Edge Cases', () => {
    test('should include proper security headers in all responses', async () => {
      const endpoints = [
        { method: 'get', path: '/api/sessions' },
        { method: 'delete', path: `/api/sessions/${sessionIds[0]}` },
        { method: 'delete', path: '/api/sessions' }
      ];

      for (const endpoint of endpoints) {
        const res = await request(server)
          [endpoint.method](endpoint.path)
          .set('Authorization', `Bearer ${accessToken}`);

        expect(res.headers['x-content-type-options']).toBe('nosniff');
        expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
        expect(res.headers['content-type']).toContain('application/json');
      }
    });

    test('should handle malformed session IDs gracefully', async () => {
      const malformedIds = ['', 'null', 'undefined', '123', 'invalid-uuid'];

      for (const id of malformedIds) {
        const res = await request(server)
          .delete(`/api/sessions/${id}`)
          .set('Authorization', `Bearer ${accessToken}`);

        expect([404, 500]).toContain(res.status);
        expect(res.body).toHaveProperty('error');
      }
    });

    test('should validate session ownership consistently', async () => {
      // Create sessions for different users
      const user1 = await prisma.user.create({
        data: {
          username: 'user1',
          email: 'user1@test.com',
          password: '$2b$10$hashedpassword',
          role: 'USER'
        }
      });

      const user2 = await prisma.user.create({
        data: {
          username: 'user2',
          email: 'user2@test.com',
          password: '$2b$10$hashedpassword',
          role: 'USER'
        }
      });

      const user1Session = await prisma.session.create({
        data: {
          userId: user1.id,
          jti: 'user1-session',
          ipAddress: '192.168.1.10',
          userAgent: 'User1 Agent',
          lastSeen: new Date(),
          revoked: false
        }
      });

      const user2Session = await prisma.session.create({
        data: {
          userId: user2.id,
          jti: 'user2-session',
          ipAddress: '192.168.1.20',
          userAgent: 'User2 Agent',
          lastSeen: new Date(),
          revoked: false
        }
      });

      const user1Token = jwt.sign(
        { userId: user1.id, username: user1.username, role: user1.role },
        process.env.JWT_SECRET || 'test-secret',
        { expiresIn: '1h' }
      );

      // User1 should not be able to see or revoke User2's sessions
      const listRes = await request(server)
        .get('/api/sessions')
        .set('Authorization', `Bearer ${user1Token}`)
        .expect(200);

      const sessionIds = listRes.body.sessions.map(s => s.id);
      expect(sessionIds).toContain(user1Session.id);
      expect(sessionIds).not.toContain(user2Session.id);

      // User1 should not be able to revoke User2's session
      const revokeRes = await request(server)
        .delete(`/api/sessions/${user2Session.id}`)
        .set('Authorization', `Bearer ${user1Token}`)
        .expect(404);

      expect(revokeRes.body.error).toBe('Session not found');

      // Cleanup
      await prisma.session.deleteMany({ where: { userId: { in: [user1.id, user2.id] } } });
      await prisma.user.deleteMany({ where: { id: { in: [user1.id, user2.id] } } });
    });
  });
});