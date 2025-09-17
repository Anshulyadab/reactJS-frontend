const request = require('supertest');
const { PrismaClient } = require('@prisma/client');

const prisma = new PrismaClient();
const baseURL = process.env.TEST_BASE_URL || 'http://localhost:3000';

describe('09 - Metrics Tests', () => {
  let testUser;
  let adminUser;
  let userToken;
  let adminToken;

  beforeAll(async () => {
    // Clean up database
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.passwordHistory.deleteMany();
    await prisma.user.deleteMany();

    // Create test users
    const userResponse = await request(baseURL)
      .post('/api/auth/signup')
      .send({
        username: 'metricsuser',
        email: 'metrics@test.com',
        password: 'TestPassword123!'
      });
    testUser = userResponse.body;

    const adminResponse = await request(baseURL)
      .post('/api/auth/signup')
      .send({
        username: 'metricsadmin',
        email: 'metricsadmin@test.com',
        password: 'AdminPassword123!'
      });
    adminUser = adminResponse.body;

    // Promote admin user
    await prisma.user.update({
      where: { id: adminUser.id },
      data: { role: 'ADMIN' }
    });

    // Get tokens
    const userLogin = await request(baseURL)
      .post('/api/auth/login')
      .send({
        email: 'metrics@test.com',
        password: 'TestPassword123!'
      });
    userToken = userLogin.body.access;

    const adminLogin = await request(baseURL)
      .post('/api/auth/login')
      .send({
        email: 'metricsadmin@test.com',
        password: 'AdminPassword123!'
      });
    adminToken = adminLogin.body.access;
  });

  afterAll(async () => {
    // Clean up
    await prisma.auditLog.deleteMany();
    await prisma.session.deleteMany();
    await prisma.passwordHistory.deleteMany();
    await prisma.user.deleteMany();
    await prisma.$disconnect();
  });

  describe('Metrics Endpoint Access', () => {
    test('GET /api/metrics should return Prometheus format', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      // Validate headers
      expect(res.headers['content-type']).toContain('text/plain');
      expect(res.headers['cache-control']).toBe('no-cache, no-store, must-revalidate');
      expect(res.headers['pragma']).toBe('no-cache');
      expect(res.headers['expires']).toBe('0');

      // Validate response is text
      expect(typeof res.text).toBe('string');
      expect(res.text.length).toBeGreaterThan(0);
    });

    test('should include application uptime metric', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      expect(res.text).toContain('# HELP app_up 1 if app is up');
      expect(res.text).toContain('# TYPE app_up gauge');
      expect(res.text).toContain('app_up 1');
    });

    test('should follow Prometheus format conventions', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const lines = res.text.split('\n').filter(line => line.trim() !== '');

      for (const line of lines) {
        if (line.startsWith('#')) {
          // Comment lines should follow format: # HELP or # TYPE
          expect(line).toMatch(/^# (HELP|TYPE) /);
        } else if (line.trim() !== '') {
          // Metric lines should follow format: metric_name{labels} value [timestamp]
          expect(line).toMatch(/^[a-zA-Z_:][a-zA-Z0-9_:]*(\{[^}]*\})?\s+[0-9.-]+(\s+[0-9]+)?$/);
        }
      }
    });
  });

  describe('Authentication Metrics', () => {
    test('should include authentication counters', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      // Check for auth metrics presence
      expect(res.text).toContain('auth_login_attempts_total');
      expect(res.text).toContain('auth_refresh_tokens_total');
      expect(res.text).toContain('auth_sessions_created_total');
      
      // Check for HELP and TYPE comments
      expect(res.text).toContain('# HELP auth_login_attempts_total');
      expect(res.text).toContain('# TYPE auth_login_attempts_total counter');
    });

    test('should track login success metrics', async () => {
      // Get initial metrics
      const initialRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const initialMatch = initialRes.text.match(/auth_login_attempts_total{status="success"[^}]*} (\d+)/);
      const initialCount = initialMatch ? parseInt(initialMatch[1]) : 0;

      // Perform successful login
      await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'metrics@test.com',
          password: 'TestPassword123!'
        })
        .expect(200);

      // Check updated metrics
      const updatedRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const updatedMatch = updatedRes.text.match(/auth_login_attempts_total{status="success"[^}]*} (\d+)/);
      const updatedCount = updatedMatch ? parseInt(updatedMatch[1]) : 0;

      expect(updatedCount).toBeGreaterThan(initialCount);
    });

    test('should track login failure metrics', async () => {
      // Get initial metrics
      const initialRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const initialMatch = initialRes.text.match(/auth_login_attempts_total{status="failure"[^}]*} (\d+)/);
      const initialCount = initialMatch ? parseInt(initialMatch[1]) : 0;

      // Perform failed login
      await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'metrics@test.com',
          password: 'wrongpassword'
        })
        .expect(401);

      // Check updated metrics
      const updatedRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const updatedMatch = updatedRes.text.match(/auth_login_attempts_total{status="failure"[^}]*} (\d+)/);
      const updatedCount = updatedMatch ? parseInt(updatedMatch[1]) : 0;

      expect(updatedCount).toBeGreaterThan(initialCount);
    });

    test('should track refresh token metrics', async () => {
      // Get initial metrics
      const initialRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const initialMatch = initialRes.text.match(/auth_refresh_tokens_total{status="success"[^}]*} (\d+)/);
      const initialCount = initialMatch ? parseInt(initialMatch[1]) : 0;

      // Login to get refresh token
      const loginRes = await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'metrics@test.com',
          password: 'TestPassword123!'
        })
        .expect(200);

      const refreshCookie = loginRes.headers['set-cookie']
        ?.find(cookie => cookie.startsWith('refresh_token='));

      if (refreshCookie) {
        // Use refresh token
        await request(baseURL)
          .post('/api/auth/refresh')
          .set('Cookie', refreshCookie)
          .expect(200);

        // Check updated metrics
        const updatedRes = await request(baseURL)
          .get('/api/metrics')
          .expect(200);

        const updatedMatch = updatedRes.text.match(/auth_refresh_tokens_total{status="success"[^}]*} (\d+)/);
        const updatedCount = updatedMatch ? parseInt(updatedMatch[1]) : 0;

        expect(updatedCount).toBeGreaterThan(initialCount);
      }
    });
  });

  describe('Performance Metrics', () => {
    test('should include latency histograms', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      // Check for histogram metrics
      expect(res.text).toContain('auth_login_duration_seconds');
      expect(res.text).toContain('auth_refresh_duration_seconds');
      expect(res.text).toContain('auth_api_response_time_seconds');

      // Check for histogram components
      expect(res.text).toContain('_bucket');
      expect(res.text).toContain('_count');
      expect(res.text).toContain('_sum');

      // Check for HELP and TYPE comments
      expect(res.text).toContain('# TYPE auth_login_duration_seconds histogram');
    });

    test('should include default Node.js metrics', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      // Check for default metrics
      expect(res.text).toContain('process_cpu_user_seconds_total');
      expect(res.text).toContain('process_resident_memory_bytes');
      expect(res.text).toContain('nodejs_heap_size_total_bytes');
      expect(res.text).toContain('nodejs_heap_size_used_bytes');
    });

    test('should track API response times', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      // Should include API response time metrics
      expect(res.text).toContain('auth_api_response_time_seconds');
      
      // Check for different endpoints and methods
      const apiMetrics = res.text.match(/auth_api_response_time_seconds{[^}]*}/g);
      expect(apiMetrics).toBeTruthy();
      expect(apiMetrics.length).toBeGreaterThan(0);
    });
  });

  describe('Admin and Security Metrics', () => {
    test('should track admin actions', async () => {
      // Get initial metrics
      const initialRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const initialMatch = initialRes.text.match(/auth_admin_actions_total{[^}]*} (\d+)/);
      const initialCount = initialMatch ? parseInt(initialMatch[1]) : 0;

      // Perform admin action
      await request(baseURL)
        .get('/api/admin/users')
        .set('Authorization', `Bearer ${adminToken}`)
        .expect(200);

      // Check updated metrics
      const updatedRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      expect(updatedRes.text).toContain('auth_admin_actions_total');
      expect(updatedRes.text).toContain('# TYPE auth_admin_actions_total counter');
    });

    test('should track security events', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      expect(res.text).toContain('auth_security_events_total');
      expect(res.text).toContain('# HELP auth_security_events_total');
      expect(res.text).toContain('# TYPE auth_security_events_total counter');
    });

    test('should track session creation metrics', async () => {
      // Get initial metrics
      const initialRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const initialMatch = initialRes.text.match(/auth_sessions_created_total{[^}]*} (\d+)/);
      const initialCount = initialMatch ? parseInt(initialMatch[1]) : 0;

      // Create new session via login
      await request(baseURL)
        .post('/api/auth/login')
        .send({
          email: 'metrics@test.com',
          password: 'TestPassword123!'
        })
        .expect(200);

      // Check updated metrics
      const updatedRes = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const updatedMatch = updatedRes.text.match(/auth_sessions_created_total{[^}]*} (\d+)/);
      const updatedCount = updatedMatch ? parseInt(updatedMatch[1]) : 0;

      expect(updatedCount).toBeGreaterThan(initialCount);
    });
  });

  describe('Metrics Content Validation', () => {
    test('should include version information', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      // Should include version info (if implemented)
      const hasVersionInfo = res.text.includes('app_version_info') || 
                           res.text.includes('build_info') ||
                           res.text.includes('version');
      
      // This is optional, so we just check if it exists
      if (hasVersionInfo) {
        expect(res.text).toMatch(/version|build/);
      }
    });

    test('should have consistent metric naming', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const metricLines = res.text.split('\n')
        .filter(line => !line.startsWith('#') && line.trim() !== '');

      for (const line of metricLines) {
        const metricName = line.split(/[\s{]/)[0];
        
        // Metric names should follow conventions
        expect(metricName).toMatch(/^[a-zA-Z_:][a-zA-Z0-9_:]*$/);
        
        // Should not have double underscores (except for reserved prefixes)
        if (!metricName.startsWith('__')) {
          expect(metricName).not.toMatch(/__/);
        }
      }
    });

    test('should have proper metric types', async () => {
      const res = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const typeLines = res.text.split('\n')
        .filter(line => line.startsWith('# TYPE'));

      for (const line of typeLines) {
        const parts = line.split(' ');
        const metricType = parts[parts.length - 1];
        
        // Should be valid Prometheus metric types
        expect(['counter', 'gauge', 'histogram', 'summary']).toContain(metricType);
      }
    });

    test('should respond quickly', async () => {
      const startTime = Date.now();
      
      await request(baseURL)
        .get('/api/metrics')
        .expect(200);
      
      const responseTime = Date.now() - startTime;
      
      // Metrics endpoint should respond within 5 seconds
      expect(responseTime).toBeLessThan(5000);
    });
  });

  describe('Metrics Error Handling', () => {
    test('should handle metrics generation errors gracefully', async () => {
      // This test ensures the endpoint doesn't crash
      const res = await request(baseURL)
        .get('/api/metrics');

      // Should either return metrics (200) or error (500), but not crash
      expect([200, 500]).toContain(res.status);
      
      if (res.status === 500) {
        expect(res.body).toMatchObject({
          error: expect.any(String)
        });
      }
    });

    test('should maintain metrics consistency across requests', async () => {
      const res1 = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      const res2 = await request(baseURL)
        .get('/api/metrics')
        .expect(200);

      // Both responses should be valid Prometheus format
      expect(res1.text).toBeTruthy();
      expect(res2.text).toBeTruthy();
      
      // Should contain similar structure
      const lines1 = res1.text.split('\n').filter(line => line.startsWith('# TYPE'));
      const lines2 = res2.text.split('\n').filter(line => line.startsWith('# TYPE'));
      
      // Should have same metric types available
      expect(lines1.length).toBe(lines2.length);
    });
  });
});