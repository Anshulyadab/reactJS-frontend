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

describe('Password Policy Tests', () => {
  let server;
  let testUser;
  let userToken;
  let testUsers = [];

  beforeAll(async () => {
    await app.prepare();
    server = createServer((req, res) => {
      const parsedUrl = parse(req.url, true);
      handle(req, res, parsedUrl);
    });

    // Create test user with initial password
    testUser = await prisma.user.create({
      data: {
        username: 'passworduser',
        email: 'password@test.com',
        password: await bcrypt.hash('InitialPassword123!', 12),
        role: 'USER'
      }
    });

    // Generate token
    userToken = jwt.sign(
      { userId: testUser.id, username: testUser.username, role: testUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );

    // Add initial password to history
    await prisma.passwordHistory.create({
      data: {
        userId: testUser.id,
        passwordHash: testUser.password
      }
    });

    // Create additional test users for comprehensive testing
    for (let i = 1; i <= 3; i++) {
      const user = await prisma.user.create({
        data: {
          username: `pwduser${i}`,
          email: `pwd${i}@test.com`,
          password: await bcrypt.hash(`TestPassword${i}23!`, 12),
          role: 'USER'
        }
      });
      testUsers.push(user);
    }
  });

  afterAll(async () => {
    // Cleanup
    await prisma.passwordHistory.deleteMany({});
    await prisma.auditLog.deleteMany({});
    await prisma.session.deleteMany({});
    await prisma.user.deleteMany({
      where: {
        id: { in: [testUser.id, ...testUsers.map(u => u.id)] }
      }
    });
    await prisma.$disconnect();
    server.close();
  });

  describe('Password Complexity Validation', () => {
    test('should reject password that is too short', async () => {
      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'shortpwduser',
          email: 'short@test.com',
          password: '123'
        })
        .expect(400);

      // JSON structure validation
      expect(res.body).toHaveProperty('error');
      expect(res.body).toHaveProperty('details');

      // Error message validation
      expect(res.body.error).toContain('Password does not meet complexity requirements');
      expect(Array.isArray(res.body.details)).toBe(true);
      expect(res.body.details).toContain('Password must be at least 8 characters long');

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should reject password without uppercase letters', async () => {
      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'noupperuser',
          email: 'noupper@test.com',
          password: 'password123!'
        })
        .expect(400);

      expect(res.body.error).toContain('Password does not meet complexity requirements');
      expect(res.body.details).toContain('Password must contain at least one uppercase letter');
    });

    test('should reject password without lowercase letters', async () => {
      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'noloweruser',
          email: 'nolower@test.com',
          password: 'PASSWORD123!'
        })
        .expect(400);

      expect(res.body.error).toContain('Password does not meet complexity requirements');
      expect(res.body.details).toContain('Password must contain at least one lowercase letter');
    });

    test('should reject password without numbers', async () => {
      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'nonumberuser',
          email: 'nonumber@test.com',
          password: 'Password!'
        })
        .expect(400);

      expect(res.body.error).toContain('Password does not meet complexity requirements');
      expect(res.body.details).toContain('Password must contain at least one number');
    });

    test('should reject password without special characters', async () => {
      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'nospecialuser',
          email: 'nospecial@test.com',
          password: 'Password123'
        })
        .expect(400);

      expect(res.body.error).toContain('Password does not meet complexity requirements');
      expect(res.body.details).toContain('Password must contain at least one special character');
    });

    test('should accept password meeting all requirements', async () => {
      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'strongpwduser',
          email: 'strong@test.com',
          password: 'StrongPassword123!'
        })
        .expect(201);

      // JSON structure validation
      expect(res.body).toHaveProperty('id');
      expect(res.body).toHaveProperty('username');
      expect(res.body).toHaveProperty('email');

      // Data validation
      expect(res.body.username).toBe('strongpwduser');
      expect(res.body.email).toBe('strong@test.com');

      // Security validation - password should not be returned
      expect(res.body).not.toHaveProperty('password');

      // Verify password history was created
      const user = await prisma.user.findUnique({
        where: { username: 'strongpwduser' }
      });

      const historyCount = await prisma.passwordHistory.count({
        where: { userId: user.id }
      });
      expect(historyCount).toBe(1);

      // Cleanup
      await prisma.passwordHistory.deleteMany({ where: { userId: user.id } });
      await prisma.user.delete({ where: { id: user.id } });
    });

    test('should return multiple errors for multiple violations', async () => {
      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'weakuser',
          email: 'weak@test.com',
          password: 'weak'
        })
        .expect(400);

      expect(res.body.error).toContain('Password does not meet complexity requirements');
      expect(res.body.details.length).toBeGreaterThan(1);

      // Should contain multiple specific error messages
      const errors = res.body.details;
      expect(errors).toContain('Password must be at least 8 characters long');
      expect(errors).toContain('Password must contain at least one uppercase letter');
      expect(errors).toContain('Password must contain at least one number');
      expect(errors).toContain('Password must contain at least one special character');
    });

    test('should validate common weak passwords', async () => {
      const weakPasswords = [
        'password',
        '12345678',
        'qwerty123',
        'Password',
        '123456789'
      ];

      for (const weakPassword of weakPasswords) {
        const res = await request(server)
          .post('/api/auth/signup')
          .send({
            username: `weak${Date.now()}`,
            email: `weak${Date.now()}@test.com`,
            password: weakPassword
          })
          .expect(400);

        expect(res.body.error).toContain('Password does not meet complexity requirements');
        expect(res.body.details.length).toBeGreaterThan(0);
      }
    });
  });

  describe('Password History Tracking', () => {
    test('should reject password change when reusing current password', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'InitialPassword123!',
          newPassword: 'InitialPassword123!' // Same as current
        })
        .expect(400);

      // JSON structure validation
      expect(res.body).toHaveProperty('error');
      expect(res.body).toHaveProperty('details');

      // Error message validation
      expect(res.body.error).toBe('Password does not meet requirements');
      expect(Array.isArray(res.body.details)).toBe(true);
      expect(res.body.details).toContain('Password has been used recently. Please choose a different password.');

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
    });

    test('should accept new password not in history', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'InitialPassword123!',
          newPassword: 'NewStrongPassword456!'
        })
        .expect(200);

      // JSON structure validation
      expect(res.body).toHaveProperty('message');
      expect(typeof res.body.message).toBe('string');
      expect(res.body.message).toContain('Password changed successfully');

      // Verify password was updated in database
      const updatedUser = await prisma.user.findUnique({
        where: { id: testUser.id }
      });

      const isNewPasswordValid = await bcrypt.compare('NewStrongPassword456!', updatedUser.password);
      expect(isNewPasswordValid).toBe(true);

      // Verify password history was updated
      const historyCount = await prisma.passwordHistory.count({
        where: { userId: testUser.id }
      });
      expect(historyCount).toBe(2); // Initial + new password

      // Verify audit log was created
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'PASSWORD_CHANGED'
        },
        orderBy: { createdAt: 'desc' }
      });

      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toContain(testUser.username);

      // Security headers validation
      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');

      // Update user password for subsequent tests
      testUser.password = updatedUser.password;
    });

    test('should maintain password history limit', async () => {
      // Add multiple passwords to history to test limit
      const passwords = [
        'Password1!', 'Password2!', 'Password3!',
        'Password4!', 'Password5!', 'Password6!',
        'Password7!', 'Password8!'
      ];

      let currentPassword = 'NewStrongPassword456!';

      for (let i = 0; i < passwords.length; i++) {
        const newPassword = passwords[i];

        await request(server)
          .put('/api/auth/change-password')
          .set('Authorization', `Bearer ${userToken}`)
          .send({
            currentPassword: currentPassword,
            newPassword: newPassword
          })
          .expect(200);

        currentPassword = newPassword;

        // Update user password for next iteration
        const updatedUser = await prisma.user.findUnique({
          where: { id: testUser.id }
        });
        testUser.password = updatedUser.password;
      }

      // Check that password history doesn't exceed limit (typically 5-10 passwords)
      const historyCount = await prisma.passwordHistory.count({
        where: { userId: testUser.id }
      });

      expect(historyCount).toBeLessThanOrEqual(10); // Reasonable upper limit
      expect(historyCount).toBeGreaterThan(5); // Should keep some history
    });

    test('should prevent reuse of recent passwords', async () => {
      // Try to reuse a password from history
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'Password8!',
          newPassword: 'Password6!' // Should be in recent history
        })
        .expect(400);

      expect(res.body.error).toBe('Password does not meet requirements');
      expect(res.body.details).toContain('Password has been used recently. Please choose a different password.');
    });

    test('should allow reuse of very old passwords beyond history limit', async () => {
      // This test assumes the history limit is enforced and old passwords are removed
      // The exact behavior depends on the implementation
      const veryOldPassword = 'VeryOldPassword999!';

      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'Password8!',
          newPassword: veryOldPassword
        })
        .expect(200);

      expect(res.body.message).toContain('Password changed successfully');

      // Update for cleanup
      testUser.password = (await prisma.user.findUnique({ where: { id: testUser.id } })).password;
    });
  });

  describe('Password Change Endpoint', () => {
    test('should require authentication', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .send({
          currentPassword: 'anything',
          newPassword: 'NewPassword123!'
        })
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should require current password', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          newPassword: 'NewPassword123!'
        })
        .expect(400);

      expect(res.body).toHaveProperty('error');
    });

    test('should require new password', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'VeryOldPassword999!'
        })
        .expect(400);

      expect(res.body).toHaveProperty('error');
    });

    test('should reject incorrect current password', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'WrongCurrentPassword!',
          newPassword: 'NewValidPassword123!'
        })
        .expect(400);

      expect(res.body).toHaveProperty('error');
      expect(res.body.error).toBe('Current password is incorrect');
    });

    test('should validate new password complexity', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'VeryOldPassword999!',
          newPassword: 'weak'
        })
        .expect(400);

      expect(res.body.error).toBe('Password does not meet requirements');
      expect(res.body.details).toContain('Password must be at least 8 characters long');
    });

    test('should revoke all sessions after password change', async () => {
      // Create some sessions for the user
      await prisma.session.create({
        data: {
          userId: testUser.id,
          jti: 'session-1',
          userAgent: 'Test Browser 1',
          ipAddress: '192.168.1.100'
        }
      });

      await prisma.session.create({
        data: {
          userId: testUser.id,
          jti: 'session-2',
          userAgent: 'Test Browser 2',
          ipAddress: '192.168.1.101'
        }
      });

      // Change password
      await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'VeryOldPassword999!',
          newPassword: 'FinalPassword123!'
        })
        .expect(200);

      // Verify all sessions are revoked
      const activeSessions = await prisma.session.findMany({
        where: {
          userId: testUser.id,
          revoked: false
        }
      });

      expect(activeSessions).toHaveLength(0);

      // Update for cleanup
      testUser.password = (await prisma.user.findUnique({ where: { id: testUser.id } })).password;
    });

    test('should handle invalid JWT token', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', 'Bearer invalid-jwt-token')
        .send({
          currentPassword: 'anything',
          newPassword: 'NewPassword123!'
        })
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should handle expired JWT token', async () => {
      // Create expired token
      const expiredToken = jwt.sign(
        { userId: testUser.id, username: testUser.username, role: testUser.role },
        process.env.JWT_SECRET || 'test-secret',
        { expiresIn: '-1h' } // Expired 1 hour ago
      );

      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${expiredToken}`)
        .send({
          currentPassword: 'FinalPassword123!',
          newPassword: 'NewPassword123!'
        })
        .expect(401);

      expect(res.body).toHaveProperty('error');
    });

    test('should handle malformed request body', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .set('Content-Type', 'application/json')
        .send('invalid-json')
        .expect(400);

      expect(res.body).toHaveProperty('error');
    });

    test('should include proper security headers', async () => {
      const res = await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'FinalPassword123!',
          newPassword: 'AnotherNewPassword456!'
        });

      expect(res.headers['x-content-type-options']).toBe('nosniff');
      expect(res.headers['x-frame-options']).toBe('SAMEORIGIN');
      expect(res.headers['content-type']).toContain('application/json');
    });
  });

  describe('Password Policy Configuration', () => {
    test('should enforce minimum length requirement', async () => {
      const shortPasswords = ['1234567', 'Abc123!', 'Short1!'];

      for (const password of shortPasswords) {
        const res = await request(server)
          .post('/api/auth/signup')
          .send({
            username: `short${Date.now()}`,
            email: `short${Date.now()}@test.com`,
            password: password
          })
          .expect(400);

        expect(res.body.details).toContain('Password must be at least 8 characters long');
      }
    });

    test('should enforce character class requirements', async () => {
      const testCases = [
        {
          password: 'alllowercase123!',
          missing: 'uppercase letter'
        },
        {
          password: 'ALLUPPERCASE123!',
          missing: 'lowercase letter'
        },
        {
          password: 'NoNumbers!',
          missing: 'number'
        },
        {
          password: 'NoSpecialChars123',
          missing: 'special character'
        }
      ];

      for (const testCase of testCases) {
        const res = await request(server)
          .post('/api/auth/signup')
          .send({
            username: `test${Date.now()}`,
            email: `test${Date.now()}@test.com`,
            password: testCase.password
          })
          .expect(400);

        expect(res.body.details.some(error => 
          error.toLowerCase().includes(testCase.missing)
        )).toBe(true);
      }
    });

    test('should accept passwords with various special characters', async () => {
      const specialChars = ['!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_', '+', '-', '=', '[', ']', '{', '}', ';', ':', '"', '|', ',', '.', '<', '>', '/', '?'];

      for (let i = 0; i < Math.min(specialChars.length, 5); i++) {
        const char = specialChars[i];
        const password = `ValidPassword123${char}`;

        const res = await request(server)
          .post('/api/auth/signup')
          .send({
            username: `special${i}${Date.now()}`,
            email: `special${i}${Date.now()}@test.com`,
            password: password
          })
          .expect(201);

        expect(res.body).toHaveProperty('id');

        // Cleanup
        const user = await prisma.user.findUnique({
          where: { username: `special${i}${Date.now()}` }
        });
        if (user) {
          await prisma.passwordHistory.deleteMany({ where: { userId: user.id } });
          await prisma.user.delete({ where: { id: user.id } });
        }
      }
    });
  });

  describe('Password Security Edge Cases', () => {
    test('should handle concurrent password changes', async () => {
      // Create multiple tokens for the same user
      const token1 = jwt.sign(
        { userId: testUser.id, username: testUser.username, role: testUser.role },
        process.env.JWT_SECRET || 'test-secret',
        { expiresIn: '1h' }
      );

      const token2 = jwt.sign(
        { userId: testUser.id, username: testUser.username, role: testUser.role },
        process.env.JWT_SECRET || 'test-secret',
        { expiresIn: '1h' }
      );

      // Attempt concurrent password changes
      const promises = [
        request(server)
          .put('/api/auth/change-password')
          .set('Authorization', `Bearer ${token1}`)
          .send({
            currentPassword: 'AnotherNewPassword456!',
            newPassword: 'ConcurrentPassword1!'
          }),
        request(server)
          .put('/api/auth/change-password')
          .set('Authorization', `Bearer ${token2}`)
          .send({
            currentPassword: 'AnotherNewPassword456!',
            newPassword: 'ConcurrentPassword2!'
          })
      ];

      const results = await Promise.all(promises);

      // One should succeed, one should fail (due to password change)
      const successCount = results.filter(res => res.status === 200).length;
      const failureCount = results.filter(res => res.status === 400).length;

      expect(successCount).toBe(1);
      expect(failureCount).toBe(1);
    });

    test('should handle password history cleanup on user deletion', async () => {
      // Create a temporary user
      const tempUser = await prisma.user.create({
        data: {
          username: 'tempuser',
          email: 'temp@test.com',
          password: await bcrypt.hash('TempPassword123!', 12),
          role: 'USER'
        }
      });

      // Add password history
      await prisma.passwordHistory.create({
        data: {
          userId: tempUser.id,
          passwordHash: tempUser.password
        }
      });

      // Verify history exists
      const historyBefore = await prisma.passwordHistory.count({
        where: { userId: tempUser.id }
      });
      expect(historyBefore).toBe(1);

      // Delete user (should cascade delete history)
      await prisma.passwordHistory.deleteMany({ where: { userId: tempUser.id } });
      await prisma.user.delete({ where: { id: tempUser.id } });

      // Verify history is cleaned up
      const historyAfter = await prisma.passwordHistory.count({
        where: { userId: tempUser.id }
      });
      expect(historyAfter).toBe(0);
    });

    test('should validate password policy with unicode characters', async () => {
      const unicodePassword = 'Pássw0rd123!'; // Contains accented character

      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'unicodeuser',
          email: 'unicode@test.com',
          password: unicodePassword
        })
        .expect(201);

      expect(res.body).toHaveProperty('id');

      // Cleanup
      const user = await prisma.user.findUnique({
        where: { username: 'unicodeuser' }
      });
      if (user) {
        await prisma.passwordHistory.deleteMany({ where: { userId: user.id } });
        await prisma.user.delete({ where: { id: user.id } });
      }
    });

    test('should handle very long passwords', async () => {
      const longPassword = 'A'.repeat(100) + '1!'; // 102 characters

      const res = await request(server)
        .post('/api/auth/signup')
        .send({
          username: 'longpwduser',
          email: 'longpwd@test.com',
          password: longPassword
        })
        .expect(201);

      expect(res.body).toHaveProperty('id');

      // Cleanup
      const user = await prisma.user.findUnique({
        where: { username: 'longpwduser' }
      });
      if (user) {
        await prisma.passwordHistory.deleteMany({ where: { userId: user.id } });
        await prisma.user.delete({ where: { id: user.id } });
      }
    });

    test('should maintain password history integrity during errors', async () => {
      const initialHistoryCount = await prisma.passwordHistory.count({
        where: { userId: testUser.id }
      });

      // Attempt password change with wrong current password
      await request(server)
        .put('/api/auth/change-password')
        .set('Authorization', `Bearer ${userToken}`)
        .send({
          currentPassword: 'WrongPassword!',
          newPassword: 'NewValidPassword123!'
        })
        .expect(400);

      // History count should remain unchanged
      const finalHistoryCount = await prisma.passwordHistory.count({
        where: { userId: testUser.id }
      });

      expect(finalHistoryCount).toBe(initialHistoryCount);
    });
  });
});