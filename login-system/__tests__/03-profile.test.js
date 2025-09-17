const request = require('supertest');
const { createServer } = require('http');
const { parse } = require('url');
const next = require('next');
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const dev = process.env.NODE_ENV !== 'production';
const hostname = 'localhost';
const port = 3002;

const app = next({ dev, hostname, port });
const handle = app.getRequestHandler();

let server;
let prisma;
let testUser;
let adminUser;
let userToken;
let adminToken;

beforeAll(async () => {
  await app.prepare();
  
  server = createServer(async (req, res) => {
    try {
      const parsedUrl = parse(req.url, true);
      await handle(req, res, parsedUrl);
    } catch (err) {
      console.error('Error occurred handling', req.url, err);
      res.statusCode = 500;
      res.end('internal server error');
    }
  });

  await new Promise((resolve) => {
    server.listen(port, (err) => {
      if (err) throw err;
      resolve();
    });
  });

  prisma = new PrismaClient();

  // Create test users
  const hashedPassword = await bcrypt.hash('TestPassword123!', 10);
  
  testUser = await prisma.user.create({
    data: {
      username: 'profiletestuser',
      email: 'profiletest@example.com',
      password: hashedPassword,
      role: 'USER',
      name: 'Test User',
      bio: 'Original bio',
      phone: '+1234567890'
    }
  });

  adminUser = await prisma.user.create({
    data: {
      username: 'profileadmin',
      email: 'profileadmin@example.com',
      password: hashedPassword,
      role: 'ADMIN',
      name: 'Admin User'
    }
  });

  // Generate tokens
  userToken = jwt.sign(
    { id: testUser.id, username: testUser.username, role: testUser.role },
    process.env.JWT_SECRET,
    { expiresIn: '1h' }
  );

  adminToken = jwt.sign(
    { id: adminUser.id, username: adminUser.username, role: adminUser.role },
    process.env.JWT_SECRET,
    { expiresIn: '1h' }
  );
});

afterAll(async () => {
  if (testUser) {
    await prisma.user.delete({ where: { id: testUser.id } }).catch(() => {});
  }
  if (adminUser) {
    await prisma.user.delete({ where: { id: adminUser.id } }).catch(() => {});
  }
  
  if (server) {
    await new Promise((resolve) => {
      server.close(resolve);
    });
  }
  if (prisma) {
    await prisma.$disconnect();
  }
});

describe('Profile Endpoint Tests', () => {
  describe('GET /api/v1/user/me', () => {
    test('should return 200 with complete user profile for valid token', async () => {
      const res = await request(server)
        .get('/api/v1/user/me')
        .set('Authorization', `Bearer ${userToken}`)
        .expect(200);

      // Validate JSON structure
      expect(res.body).toMatchObject({
        id: expect.any(String),
        username: expect.any(String),
        role: expect.stringMatching(/^(USER|ADMIN)$/),
        name: expect.any(String),
        bio: expect.any(String),
        phone: expect.any(String),
        createdAt: expect.any(String),
        updatedAt: expect.any(String)
      });

      // Validate specific values
      expect(res.body.id).toBe(testUser.id);
      expect(res.body.username).toBe('profiletestuser');
      expect(res.body.role).toBe('USER');
      expect(res.body.name).toBe('Test User');
      expect(res.body.bio).toBe('Original bio');
      expect(res.body.phone).toBe('+1234567890');

      // Should not expose sensitive fields
      expect(res.body).not.toHaveProperty('password');
      expect(res.body).not.toHaveProperty('email');
      expect(res.body).not.toHaveProperty('twoFactorSecret');
    });

    test('should return 401 for missing authorization token', async () => {
      const res = await request(server)
        .get('/api/v1/user/me')
        .expect(401);

      expect(res.body).toMatchObject({
        error: expect.any(String)
      });
    });

    test('should return 401 for invalid authorization token', async () => {
      const res = await request(server)
        .get('/api/v1/user/me')
        .set('Authorization', 'Bearer invalid-token')
        .expect(401);

      expect(res.body).toMatchObject({
        error: expect.any(String)
      });
    });

    test('should return 401 for expired token', async () => {
      const expiredToken = jwt.sign(
        { id: testUser.id, username: testUser.username, role: testUser.role },
        process.env.JWT_SECRET,
        { expiresIn: '-1h' }
      );

      const res = await request(server)
        .get('/api/v1/user/me')
        .set('Authorization', `Bearer ${expiredToken}`)
        .expect(401);

      expect(res.body).toMatchObject({
        error: expect.any(String)
      });
    });

    test('should include security headers', async () => {
      const res = await request(server)
        .get('/api/v1/user/me')
        .set('Authorization', `Bearer ${userToken}`)
        .expect(200);

      expect(res.headers['content-type']).toMatch(/application\/json/);
      expect(res.headers['x-content-type-options']).toBe('nosniff');
    });

    test('should handle null profile fields gracefully', async () => {
      // Create user with null fields
      const nullUser = await prisma.user.create({
        data: {
          username: 'nulluser',
          email: 'null@example.com',
          password: await bcrypt.hash('TestPassword123!', 10),
          role: 'USER',
          name: null,
          bio: null,
          phone: null
        }
      });

      const nullToken = jwt.sign(
        { id: nullUser.id, username: nullUser.username, role: nullUser.role },
        process.env.JWT_SECRET,
        { expiresIn: '1h' }
      );

      const res = await request(server)
        .get('/api/v1/user/me')
        .set('Authorization', `Bearer ${nullToken}`)
        .expect(200);

      expect(res.body.name).toBeNull();
      expect(res.body.bio).toBeNull();
      expect(res.body.phone).toBeNull();

      // Cleanup
      await prisma.user.delete({ where: { id: nullUser.id } });
    });
  });

  describe('PUT /api/v1/user/update', () => {
    test('should update profile with valid data and return correct JSON', async () => {
      const updateData = {
        name: 'Updated Name',
        bio: 'Updated bio content',
        phone: '+9876543210'
      };

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(updateData)
        .expect(200);

      // Validate JSON structure
      expect(res.body).toMatchObject({
        id: expect.any(String),
        username: expect.any(String),
        role: expect.stringMatching(/^(USER|ADMIN)$/),
        name: expect.any(String),
        phone: expect.any(String),
        bio: expect.any(String),
        updatedAt: expect.any(String)
      });

      // Validate updated fields
      expect(res.body.name).toBe(updateData.name);
      expect(res.body.bio).toBe(updateData.bio);
      expect(res.body.phone).toBe(updateData.phone);

      // Validate unchanged fields
      expect(res.body.id).toBe(testUser.id);
      expect(res.body.username).toBe('profiletestuser');
      expect(res.body.role).toBe('USER');

      // Verify database was updated
      const updatedUser = await prisma.user.findUnique({
        where: { id: testUser.id }
      });
      expect(updatedUser.name).toBe(updateData.name);
      expect(updatedUser.bio).toBe(updateData.bio);
      expect(updatedUser.phone).toBe(updateData.phone);
    });

    test('should allow partial updates', async () => {
      const partialUpdate = { name: 'Only Name Updated' };

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(partialUpdate)
        .expect(200);

      expect(res.body.name).toBe('Only Name Updated');
      // Other fields should remain unchanged from previous test
      expect(res.body.bio).toBe('Updated bio content');
      expect(res.body.phone).toBe('+9876543210');
    });

    test('should validate input data and return 400 for invalid data', async () => {
      const invalidData = {
        name: '', // Empty name should fail
        phone: 'invalid-phone-format',
        bio: 'x'.repeat(501) // Too long bio
      };

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(invalidData)
        .expect(400);

      expect(res.body).toMatchObject({
        error: 'Invalid input',
        details: expect.any(Object)
      });
    });

    test('should return 401 for missing authorization', async () => {
      const updateData = { name: 'New Name' };

      const res = await request(server)
        .put('/api/v1/user/update')
        .send(updateData)
        .expect(401);

      expect(res.body).toMatchObject({
        error: expect.any(String)
      });
    });

    test('should return 401 for invalid token', async () => {
      const updateData = { name: 'New Name' };

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', 'Bearer invalid-token')
        .send(updateData)
        .expect(401);

      expect(res.body).toMatchObject({
        error: expect.any(String)
      });
    });

    test('should validate phone number format', async () => {
      const invalidPhoneData = { phone: '123' }; // Too short

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(invalidPhoneData)
        .expect(400);

      expect(res.body.error).toBe('Invalid input');
    });

    test('should validate bio length', async () => {
      const longBioData = { bio: 'x'.repeat(501) }; // Too long

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(longBioData)
        .expect(400);

      expect(res.body.error).toBe('Invalid input');
    });

    test('should validate avatar URL format', async () => {
      const validAvatarData = { avatar: 'https://example.com/avatar.jpg' };

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(validAvatarData)
        .expect(200);

      expect(res.body).toBeTruthy();
    });

    test('should reject invalid avatar URL', async () => {
      const invalidAvatarData = { avatar: 'not-a-url' };

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(invalidAvatarData)
        .expect(400);

      expect(res.body.error).toBe('Invalid input');
    });

    test('should create audit log for profile updates', async () => {
      const updateData = { name: 'Audit Test Name' };

      await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(updateData)
        .expect(200);

      // Check audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'PROFILE_UPDATE'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      const details = JSON.parse(auditLog.details);
      expect(details.targetUserId).toBe(testUser.id);
      expect(details.changes.name).toBe('Audit Test Name');
    });

    test('should prevent users from updating other users profiles', async () => {
      const otherUser = await prisma.user.create({
        data: {
          username: 'otheruser',
          email: 'other@example.com',
          password: await bcrypt.hash('TestPassword123!', 10),
          role: 'USER'
        }
      });

      const updateData = { name: 'Hacked Name' };

      const res = await request(server)
        .put(`/api/v1/user/update?userId=${otherUser.id}`)
        .set('Authorization', `Bearer ${userToken}`)
        .send(updateData)
        .expect(403);

      expect(res.body).toMatchObject({
        error: 'Forbidden'
      });

      // Cleanup
      await prisma.user.delete({ where: { id: otherUser.id } });
    });

    test('should allow admin to update other users profiles', async () => {
      const updateData = { name: 'Admin Updated Name' };

      const res = await request(server)
        .put(`/api/v1/user/update?userId=${testUser.id}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send(updateData)
        .expect(200);

      expect(res.body.name).toBe('Admin Updated Name');

      // Verify audit log shows admin action
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: adminUser.id,
          action: 'PROFILE_UPDATE'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      const details = JSON.parse(auditLog.details);
      expect(details.targetUserId).toBe(testUser.id);
    });

    test('should return 404 for non-existent user update', async () => {
      const fakeUserId = '00000000-0000-0000-0000-000000000000';
      const updateData = { name: 'New Name' };

      const res = await request(server)
        .put(`/api/v1/user/update?userId=${fakeUserId}`)
        .set('Authorization', `Bearer ${adminToken}`)
        .send(updateData)
        .expect(404);

      expect(res.body).toMatchObject({
        error: 'User not found'
      });
    });

    test('should handle malformed JSON gracefully', async () => {
      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .set('Content-Type', 'application/json')
        .send('invalid json')
        .expect(400);

      expect(res.body).toHaveProperty('error');
    });

    test('should ignore unknown fields in update', async () => {
      const updateData = {
        name: 'Valid Name',
        unknownField: 'should be ignored',
        role: 'ADMIN' // Should be ignored - not in schema
      };

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .send(updateData)
        .expect(200);

      expect(res.body.name).toBe('Valid Name');
      expect(res.body.role).toBe('USER'); // Should remain unchanged
      expect(res.body).not.toHaveProperty('unknownField');
    });
  });

  describe('Profile Security Tests', () => {
    test('should include security headers in responses', async () => {
      const res = await request(server)
        .get('/api/v1/user/me')
        .set('Authorization', `Bearer ${userToken}`)
        .expect(200);

      expect(res.headers['content-type']).toMatch(/application\/json/);
      expect(res.headers['x-content-type-options']).toBe('nosniff');
    });

    test('should not expose sensitive information in error messages', async () => {
      const res = await request(server)
        .get('/api/v1/user/me')
        .set('Authorization', 'Bearer invalid-token')
        .expect(401);

      const responseString = JSON.stringify(res.body);
      expect(responseString).not.toMatch(/password/i);
      expect(responseString).not.toMatch(/secret/i);
      expect(responseString).not.toMatch(/database/i);
    });

    test('should validate content-type for updates', async () => {
      const updateData = { name: 'Test Name' };

      const res = await request(server)
        .put('/api/v1/user/update')
        .set('Authorization', `Bearer ${userToken}`)
        .set('Content-Type', 'text/plain')
        .send(JSON.stringify(updateData))
        .expect(400);

      expect(res.body).toHaveProperty('error');
    });

    test('should handle concurrent profile updates safely', async () => {
      const promises = [
        request(server)
          .put('/api/v1/user/update')
          .set('Authorization', `Bearer ${userToken}`)
          .send({ name: 'Concurrent Update 1' }),
        request(server)
          .put('/api/v1/user/update')
          .set('Authorization', `Bearer ${userToken}`)
          .send({ name: 'Concurrent Update 2' })
      ];

      const responses = await Promise.all(promises);
      
      // Both should succeed
      responses.forEach(res => {
        expect(res.status).toBe(200);
      });

      // Final state should be consistent
      const finalUser = await prisma.user.findUnique({
        where: { id: testUser.id }
      });
      expect(['Concurrent Update 1', 'Concurrent Update 2']).toContain(finalUser.name);
    });
  });
});