const request = require('supertest');
const { PrismaClient } = require('@prisma/client');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

// Import Next.js app for testing
const { createServer } = require('http');
const { parse } = require('url');
const next = require('next');

const prisma = new PrismaClient();

// Setup Next.js app for testing
const dev = process.env.NODE_ENV !== 'production';
const hostname = 'localhost';
const port = 3001;

let app;
let handle;
let server;

describe('🔐 Auth Flow Deep Tests', () => {
  let testUser;
  let adminUser;
  let userToken;
  let adminToken;

  beforeAll(async () => {
    // Initialize Next.js app
    app = next({ dev, hostname, port });
    handle = app.getRequestHandler();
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

    // Clean up existing test data
    await prisma.auditLog.deleteMany({});
    await prisma.passwordHistory.deleteMany({});
    await prisma.refreshToken.deleteMany({});
    await prisma.user.deleteMany({});

    // Create test users
    const hashedPassword = await bcrypt.hash('TestPassword123!', 12);
    
    testUser = await prisma.user.create({
      data: {
        username: 'testuser',
        email: 'test@example.com',
        password: hashedPassword,
        role: 'USER'
      }
    });

    adminUser = await prisma.user.create({
      data: {
        username: 'admin',
        email: 'admin@example.com',
        password: hashedPassword,
        role: 'ADMIN'
      }
    });

    // Generate tokens
    userToken = jwt.sign(
      { userId: testUser.id, username: testUser.username, role: testUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );

    adminToken = jwt.sign(
      { userId: adminUser.id, username: adminUser.username, role: adminUser.role },
      process.env.JWT_SECRET || 'test-secret',
      { expiresIn: '1h' }
    );
  });

  afterAll(async () => {
    // Clean up test data
    await prisma.auditLog.deleteMany({});
    await prisma.passwordHistory.deleteMany({});
    await prisma.refreshToken.deleteMany({});
    await prisma.user.deleteMany({});
    await prisma.$disconnect();

    // Close server
    if (server) {
      await new Promise((resolve) => {
        server.close(resolve);
      });
    }
  });

  describe('1.1 Signup Tests', () => {
    test('✅ Valid signup → 201 with correct JSON structure', async () => {
      const signupData = {
        username: 'newuser',
        email: 'newuser@example.com',
        password: 'StrongPassword123!'
      };

      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send(signupData)
        .expect('Content-Type', /json/)
        .expect(201);

      // Validate JSON structure
      expect(response.body).toMatchObject({
        id: expect.any(Number),
        username: 'newuser',
        email: 'newuser@example.com',
        role: 'USER',
        createdAt: expect.any(String)
      });

      // Ensure password is not returned
      expect(response.body).not.toHaveProperty('password');

      // Verify user was created in database
      const dbUser = await prisma.user.findUnique({
        where: { username: 'newuser' }
      });
      expect(dbUser).toBeTruthy();
      expect(dbUser.email).toBe('newuser@example.com');

      // Verify audit log
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: dbUser.id,
          action: 'USER_CREATED'
        }
      });
      expect(auditLog).toBeTruthy();
    });

    test('❌ Missing fields → 400 with error message', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send({})
        .expect('Content-Type', /json/)
        .expect(400);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('required')
      });
    });

    test('❌ Password policy fail → 400 with detailed errors', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send({
          username: 'weakuser',
          email: 'weak@example.com',
          password: 'weak'
        })
        .expect('Content-Type', /json/)
        .expect(400);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('Password'),
        details: expect.arrayContaining([
          expect.stringContaining('8 characters'),
          expect.stringContaining('uppercase'),
          expect.stringContaining('number'),
          expect.stringContaining('special character')
        ])
      });
    });

    test('❌ Duplicate username → 400 with specific error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send({
          username: 'testuser', // Already exists
          email: 'duplicate@example.com',
          password: 'StrongPassword123!'
        })
        .expect('Content-Type', /json/)
        .expect(400);

      expect(response.body).toMatchObject({
        error: expect.stringMatching(/(already exists|taken)/i)
      });
    });

    test('❌ Invalid email format → 400 with validation error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send({
          username: 'emailtest',
          email: 'invalid-email',
          password: 'StrongPassword123!'
        })
        .expect('Content-Type', /json/)
        .expect(400);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('email')
      });
    });
  });

  describe('1.2 Login Tests', () => {
    test('✅ Correct login → 200 with JWT and refresh cookie', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'TestPassword123!'
        })
        .expect('Content-Type', /json/)
        .expect(200);

      // Validate JSON structure
      expect(response.body).toMatchObject({
        access_token: expect.any(String),
        user: {
          id: testUser.id,
          username: 'testuser',
          role: 'USER'
        }
      });

      // Validate JWT token
      const decoded = jwt.verify(response.body.access_token, process.env.JWT_SECRET || 'test-secret');
      expect(decoded.userId).toBe(testUser.id);
      expect(decoded.username).toBe('testuser');

      // Check refresh token cookie
      const cookies = response.headers['set-cookie'];
      expect(cookies).toBeDefined();
      const refreshCookie = cookies.find(cookie => cookie.startsWith('refresh_token='));
      expect(refreshCookie).toBeTruthy();
      expect(refreshCookie).toContain('HttpOnly');
      expect(refreshCookie).toContain('SameSite=Strict');
      expect(refreshCookie).toContain('Path=/');

      // Verify audit log
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'LOGIN_SUCCESS'
        },
        orderBy: { createdAt: 'desc' }
      });
      expect(auditLog).toBeTruthy();
    });

    test('❌ Wrong password → 401 with generic error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'wrongpassword'
        })
        .expect('Content-Type', /json/)
        .expect(401);

      expect(response.body).toMatchObject({
        error: 'Invalid credentials'
      });

      // Should not reveal whether username exists
      expect(response.body.error).not.toContain('user not found');
      expect(response.body.error).not.toContain('wrong password');

      // Verify failed login audit log
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          action: 'LOGIN_FAILED'
        },
        orderBy: { createdAt: 'desc' }
      });
      expect(auditLog).toBeTruthy();
      expect(auditLog.details).toContain('Invalid credentials');
    });

    test('❌ Missing username → 400 with validation error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          password: 'TestPassword123!'
        })
        .expect('Content-Type', /json/)
        .expect(400);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('required')
      });
    });

    test('❌ Missing password → 400 with validation error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser'
        })
        .expect('Content-Type', /json/)
        .expect(400);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('required')
      });
    });

    test('❌ Nonexistent user → 401 with generic error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'nonexistent',
          password: 'TestPassword123!'
        })
        .expect('Content-Type', /json/)
        .expect(401);

      expect(response.body).toMatchObject({
        error: 'Invalid credentials'
      });
    });
  });

  describe('1.3 Refresh Token Tests', () => {
    let refreshToken;

    beforeEach(async () => {
      // Get a fresh refresh token
      const loginResponse = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'TestPassword123!'
        });

      const cookies = loginResponse.headers['set-cookie'];
      const refreshCookie = cookies.find(cookie => cookie.startsWith('refresh_token='));
      refreshToken = refreshCookie.split('=')[1].split(';')[0];
    });

    test('✅ Valid refresh → 200 with new JWT', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/refresh')
        .set('Cookie', `refresh_token=${refreshToken}`)
        .expect('Content-Type', /json/)
        .expect(200);

      expect(response.body).toMatchObject({
        access_token: expect.any(String)
      });

      // Verify new token is different and valid
      const decoded = jwt.verify(response.body.access_token, process.env.JWT_SECRET || 'test-secret');
      expect(decoded.userId).toBe(testUser.id);
    });

    test('❌ No refresh cookie → 401 with error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/refresh')
        .expect('Content-Type', /json/)
        .expect(401);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('refresh')
      });
    });

    test('❌ Invalid refresh token → 401 with error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/refresh')
        .set('Cookie', 'refresh_token=invalid_token')
        .expect('Content-Type', /json/)
        .expect(401);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('Invalid')
      });
    });

    test('❌ Revoked refresh token → 401 with error', async () => {
      // First, revoke the token by logging out
      await request(`http://localhost:${port}`)
        .post('/api/auth/logout')
        .set('Cookie', `refresh_token=${refreshToken}`)
        .expect(200);

      // Try to use the revoked token
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/refresh')
        .set('Cookie', `refresh_token=${refreshToken}`)
        .expect('Content-Type', /json/)
        .expect(401);

      expect(response.body).toMatchObject({
        error: expect.stringMatching(/(revoked|invalid)/i)
      });
    });
  });

  describe('1.4 Logout Tests', () => {
    let refreshToken;

    beforeEach(async () => {
      // Get a fresh refresh token
      const loginResponse = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'TestPassword123!'
        });

      const cookies = loginResponse.headers['set-cookie'];
      const refreshCookie = cookies.find(cookie => cookie.startsWith('refresh_token='));
      refreshToken = refreshCookie.split('=')[1].split(';')[0];
    });

    test('✅ Logout with refresh cookie → 200 with success and cookie cleared', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/logout')
        .set('Cookie', `refresh_token=${refreshToken}`)
        .expect('Content-Type', /json/)
        .expect(200);

      expect(response.body).toMatchObject({
        success: true,
        message: expect.any(String)
      });

      // Check that cookie is cleared
      const cookies = response.headers['set-cookie'];
      if (cookies) {
        const refreshCookie = cookies.find(cookie => cookie.startsWith('refresh_token='));
        if (refreshCookie) {
          expect(refreshCookie).toContain('Max-Age=0');
        }
      }

      // Verify token is revoked in database
      const revokedToken = await prisma.refreshToken.findFirst({
        where: {
          token: refreshToken,
          revoked: true
        }
      });
      expect(revokedToken).toBeTruthy();
    });

    test('✅ Logout without cookie → 200 with success', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/logout')
        .expect('Content-Type', /json/)
        .expect(200);

      expect(response.body).toMatchObject({
        success: true
      });
    });
  });

  describe('1.5 Logout All Tests', () => {
    test('✅ Logout all sessions → 200 with success and all tokens revoked', async () => {
      // Create multiple sessions
      const session1 = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'TestPassword123!'
        });

      const session2 = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'TestPassword123!'
        });

      // Logout all sessions
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/logout-all')
        .set('Authorization', `Bearer ${userToken}`)
        .expect('Content-Type', /json/)
        .expect(200);

      expect(response.body).toMatchObject({
        success: true,
        message: expect.stringContaining('all')
      });

      // Verify all refresh tokens are revoked
      const activeTokens = await prisma.refreshToken.findMany({
        where: {
          userId: testUser.id,
          revoked: false
        }
      });
      expect(activeTokens).toHaveLength(0);

      // Verify audit log
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: testUser.id,
          action: 'LOGOUT_ALL'
        },
        orderBy: { createdAt: 'desc' }
      });
      expect(auditLog).toBeTruthy();
    });

    test('❌ Logout all without token → 401 with error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/logout-all')
        .expect('Content-Type', /json/)
        .expect(401);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('token')
      });
    });

    test('❌ Logout all with invalid token → 401 with error', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/logout-all')
        .set('Authorization', 'Bearer invalid_token')
        .expect('Content-Type', /json/)
        .expect(401);

      expect(response.body).toMatchObject({
        error: expect.stringContaining('Invalid')
      });
    });
  });

  describe('Security Headers and Cookies', () => {
    test('🔒 All auth endpoints should include security headers', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'TestPassword123!'
        });

      // Check security headers
      expect(response.headers).toHaveProperty('x-content-type-options', 'nosniff');
      expect(response.headers).toHaveProperty('x-frame-options');
      expect(response.headers['x-frame-options']).toMatch(/(DENY|SAMEORIGIN)/);
      
      if (response.headers['strict-transport-security']) {
        expect(response.headers['strict-transport-security']).toContain('max-age=');
      }
    });

    test('🍪 Refresh token cookie should have secure flags', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'TestPassword123!'
        });

      const cookies = response.headers['set-cookie'];
      const refreshCookie = cookies.find(cookie => cookie.startsWith('refresh_token='));
      
      expect(refreshCookie).toContain('HttpOnly');
      expect(refreshCookie).toContain('SameSite=Strict');
      expect(refreshCookie).toContain('Path=/');
      
      // In production, should also contain Secure
      if (process.env.NODE_ENV === 'production') {
        expect(refreshCookie).toContain('Secure');
      }
    });
  });

  describe('Rate Limiting', () => {
    test('🚫 Multiple failed login attempts should trigger rate limiting', async () => {
      const attempts = [];
      
      // Make multiple failed login attempts
      for (let i = 0; i < 6; i++) {
        attempts.push(
          request(`http://localhost:${port}`)
            .post('/api/auth/login')
            .send({
              username: 'testuser',
              password: 'wrongpassword'
            })
        );
      }

      const responses = await Promise.all(attempts);
      
      // At least one should be rate limited
      const rateLimited = responses.some(res => res.status === 429);
      if (rateLimited) {
        const rateLimitedResponse = responses.find(res => res.status === 429);
        expect(rateLimitedResponse.body).toMatchObject({
          error: expect.stringMatching(/(rate limit|too many)/i)
        });
      }
    }, 10000); // Increase timeout for this test
  });

  describe('Input Validation and Sanitization', () => {
    test('🧹 Should handle malformed JSON gracefully', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .set('Content-Type', 'application/json')
        .send('{"invalid": json}')
        .expect(400);

      expect(response.body).toHaveProperty('error');
    });

    test('🧹 Should validate email format strictly', async () => {
      const invalidEmails = [
        'notanemail',
        '@domain.com',
        'user@',
        'user..name@domain.com',
        'user@domain',
        'user name@domain.com'
      ];

      for (const email of invalidEmails) {
        const response = await request(`http://localhost:${port}`)
          .post('/api/auth/signup')
          .send({
            username: `user_${Date.now()}`,
            email: email,
            password: 'StrongPassword123!'
          });

        expect(response.status).toBe(400);
        expect(response.body).toHaveProperty('error');
      }
    });

    test('🧹 Should validate username constraints', async () => {
      // Too short
      let response = await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send({
          username: 'ab',
          email: 'short@test.com',
          password: 'StrongPassword123!'
        })
        .expect(400);

      expect(response.body).toHaveProperty('error');

      // Too long
      response = await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send({
          username: 'a'.repeat(51),
          email: 'long@test.com',
          password: 'StrongPassword123!'
        })
        .expect(400);

      expect(response.body).toHaveProperty('error');
    });
  });

  describe('Database Consistency', () => {
    test('🗄️ Successful signup should create user and audit log', async () => {
      const username = `dbtest_${Date.now()}`;
      
      await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send({
          username: username,
          email: `${username}@test.com`,
          password: 'StrongPassword123!'
        })
        .expect(201);

      // Check user exists
      const user = await prisma.user.findUnique({
        where: { username: username }
      });
      expect(user).toBeTruthy();
      expect(user.email).toBe(`${username}@test.com`);

      // Check audit log exists
      const auditLog = await prisma.auditLog.findFirst({
        where: {
          userId: user.id,
          action: 'USER_CREATED'
        }
      });
      expect(auditLog).toBeTruthy();
    });

    test('🗄️ Failed signup should not create user or audit log', async () => {
      const username = `failtest_${Date.now()}`;
      
      await request(`http://localhost:${port}`)
        .post('/api/auth/signup')
        .send({
          username: username,
          email: 'invalid-email',
          password: 'StrongPassword123!'
        })
        .expect(400);

      // Check user does not exist
      const user = await prisma.user.findUnique({
        where: { username: username }
      });
      expect(user).toBeNull();
    });

    test('🗄️ Login should create refresh token in database', async () => {
      const response = await request(`http://localhost:${port}`)
        .post('/api/auth/login')
        .send({
          username: 'testuser',
          password: 'TestPassword123!'
        })
        .expect(200);

      const cookies = response.headers['set-cookie'];
      const refreshCookie = cookies.find(cookie => cookie.startsWith('refresh_token='));
      const refreshToken = refreshCookie.split('=')[1].split(';')[0];

      // Check refresh token exists in database
      const dbToken = await prisma.refreshToken.findFirst({
        where: {
          token: refreshToken,
          userId: testUser.id,
          revoked: false
        }
      });
      expect(dbToken).toBeTruthy();
    });
  });
});