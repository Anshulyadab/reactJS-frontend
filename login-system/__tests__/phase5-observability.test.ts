import { testClient } from './test-client';
import { PrismaClient } from '@prisma/client';
import { NextRequest } from 'next/server';
import { createMocks } from 'node-mocks-http';

const prisma = new PrismaClient();

describe('Phase 5: Observability Tests', () => {
  beforeAll(async () => {
    // Ensure clean state
    await testClient.clearDatabase();
  });

  describe('Part 5.2: Metrics Endpoint', () => {
    test('should expose /metrics endpoint', async () => {
      const response = await testClient.get('/api/metrics');
      
      expect(response.status).toBe(200);
      expect(response.headers['content-type']).toContain('text/plain');
    });

    test('should include authentication metrics', async () => {
      const response = await testClient.get('/api/metrics');
      const metricsText = response.data;
      
      // Check for authentication counters (using actual metric names from metrics.ts)
      expect(metricsText).toContain('auth_login_attempts_total');
      expect(metricsText).toContain('auth_sessions_created_total');
      expect(metricsText).toContain('auth_refresh_tokens_total');
    });

    test('should include refresh token metrics', async () => {
      const response = await testClient.get('/api/metrics');
      const metricsText = response.data;
      
      // Check for refresh token metrics (using actual metric names)
      expect(metricsText).toContain('auth_refresh_tokens_total');
      expect(metricsText).toContain('auth_refresh_duration_seconds');
    });

    test('should include latency histograms', async () => {
      const response = await testClient.get('/api/metrics');
      const metricsText = response.data;
      
      // Check for histogram metrics
      expect(metricsText).toContain('auth_login_duration_seconds');
      expect(metricsText).toContain('_bucket');
      expect(metricsText).toContain('_count');
      expect(metricsText).toContain('_sum');
    });

    test('should increment login success counter', async () => {
      // Get initial metrics
      const initialResponse = await testClient.get('/api/metrics');
      const initialMetrics = initialResponse.data;
      
      // Extract initial login count (using correct metric name)
      const initialLoginMatch = initialMetrics.match(/auth_login_attempts_total{status="success"[^}]*} (\d+)/);
      const initialLoginCount = initialLoginMatch ? parseInt(initialLoginMatch[1]) : 0;
      
      // Perform a successful login
      const user = await testClient.createTestUser();
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });
      
      // Get updated metrics
      const updatedResponse = await testClient.get('/api/metrics');
      const updatedMetrics = updatedResponse.data;
      
      // Check that login counter incremented
      const updatedLoginMatch = updatedMetrics.match(/auth_login_attempts_total{status="success"[^}]*} (\d+)/);
      const updatedLoginCount = updatedLoginMatch ? parseInt(updatedLoginMatch[1]) : 0;
      
      expect(updatedLoginCount).toBe(initialLoginCount + 1);
    });

    test('should increment login failure counter', async () => {
      // Get initial metrics
      const initialResponse = await testClient.get('/api/metrics');
      const initialMetrics = initialResponse.data;
      
      // Extract initial failure count (using correct metric name)
      const initialFailureMatch = initialMetrics.match(/auth_login_attempts_total{status="failure"[^}]*} (\d+)/);
      const initialFailureCount = initialFailureMatch ? parseInt(initialFailureMatch[1]) : 0;
      
      // Perform a failed login
      const user = await testClient.createTestUser();
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'wrongpassword',
      });
      
      // Get updated metrics
      const updatedResponse = await testClient.get('/api/metrics');
      const updatedMetrics = updatedResponse.data;
      
      // Check that failure counter incremented
      const updatedFailureMatch = updatedMetrics.match(/auth_login_attempts_total{status="failure"[^}]*} (\d+)/);
      const updatedFailureCount = updatedFailureMatch ? parseInt(updatedFailureMatch[1]) : 0;
      
      expect(updatedFailureCount).toBe(initialFailureCount + 1);
    });

    test('should track session creation metrics', async () => {
      // Get initial metrics
      const initialResponse = await testClient.get('/api/metrics');
      const initialMetrics = initialResponse.data;
      
      // Extract initial session count
      const initialSessionMatch = initialMetrics.match(/auth_sessions_created_total (\d+)/);
      const initialSessionCount = initialSessionMatch ? parseInt(initialSessionMatch[1]) : 0;
      
      // Create a session via login
      const user = await testClient.createTestUser();
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });
      
      // Get updated metrics
      const updatedResponse = await testClient.get('/api/metrics');
      const updatedMetrics = updatedResponse.data;
      
      // Check that session counter incremented
      const updatedSessionMatch = updatedMetrics.match(/auth_sessions_created_total (\d+)/);
      const updatedSessionCount = updatedSessionMatch ? parseInt(updatedSessionMatch[1]) : 0;
      
      expect(updatedSessionCount).toBe(initialSessionCount + 1);
    });
  });

  describe('Part 5.2: Structured Logging', () => {
    let originalConsoleLog: typeof console.log;
    let logOutput: string[] = [];

    beforeEach(() => {
      logOutput = [];
      originalConsoleLog = console.log;
      console.log = jest.fn((message) => {
        logOutput.push(message);
      });
    });

    afterEach(() => {
      console.log = originalConsoleLog;
    });

    test('should log structured JSON with request ID', async () => {
      const user = await testClient.createTestUser();
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      // Check if any log entries contain structured JSON
      const structuredLogs = logOutput.filter(log => {
        try {
          const parsed = JSON.parse(log);
          return parsed.reqId && parsed.level;
        } catch {
          return false;
        }
      });

      expect(structuredLogs.length).toBeGreaterThan(0);
    });

    test('should include user ID in authentication logs', async () => {
      const user = await testClient.createTestUser();
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      // Look for logs that include userId
      const userLogs = logOutput.filter(log => {
        try {
          const parsed = JSON.parse(log);
          return parsed.userId && parsed.action;
        } catch {
          return false;
        }
      });

      expect(userLogs.length).toBeGreaterThan(0);
    });

    test('should log login success events', async () => {
      const user = await testClient.createTestUser();
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });

      // Look for login success logs
      const loginLogs = logOutput.filter(log => {
        try {
          const parsed = JSON.parse(log);
          return parsed.action === 'login_success' || parsed.msg?.includes('login_success');
        } catch {
          return false;
        }
      });

      expect(loginLogs.length).toBeGreaterThan(0);
    });

    test('should log login failure events', async () => {
      const user = await testClient.createTestUser();
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'wrongpassword',
      });

      // Look for login failure logs
      const failureLogs = logOutput.filter(log => {
        try {
          const parsed = JSON.parse(log);
          return parsed.action === 'login_failure' || parsed.msg?.includes('login_failure');
        } catch {
          return false;
        }
      });

      expect(failureLogs.length).toBeGreaterThan(0);
    });

    test('should include request correlation ID', async () => {
      const response = await testClient.get('/api/health');
      const requestId = response.headers['x-request-id'];

      // Look for logs that include the same request ID
      const correlatedLogs = logOutput.filter(log => {
        try {
          const parsed = JSON.parse(log);
          return parsed.reqId === requestId;
        } catch {
          return false;
        }
      });

      // Should have at least one log entry with the request ID
      expect(correlatedLogs.length).toBeGreaterThan(0);
    });

    test('should log API request duration', async () => {
      await testClient.get('/api/health');

      // Look for logs that include duration/timing information
      const durationLogs = logOutput.filter(log => {
        try {
          const parsed = JSON.parse(log);
          return parsed.duration !== undefined || parsed.responseTime !== undefined;
        } catch {
          return false;
        }
      });

      expect(durationLogs.length).toBeGreaterThan(0);
    });

    test('should include proper log levels', async () => {
      const user = await testClient.createTestUser();
      
      // Generate both success and failure logs
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'TestPassword123!',
      });
      
      await testClient.post('/api/auth/login', {
        email: user.email,
        password: 'wrongpassword',
      });

      // Check for different log levels
      const logLevels = new Set();
      logOutput.forEach(log => {
        try {
          const parsed = JSON.parse(log);
          if (parsed.level) {
            logLevels.add(parsed.level);
          }
        } catch {
          // Ignore non-JSON logs
        }
      });

      // Should have multiple log levels (info, warn, error, etc.)
      expect(logLevels.size).toBeGreaterThan(0);
      expect([...logLevels]).toContain('info');
    });
  });

  describe('Part 5.2: Log Context and Metadata', () => {
    test('should include IP address in security logs', async () => {
      const user = await testClient.createTestUser();
      
      // Mock console to capture logs
      const logs: string[] = [];
      const originalLog = console.log;
      console.log = jest.fn((message) => logs.push(message));

      try {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'TestPassword123!',
        });

        // Look for logs with IP address
        const ipLogs = logs.filter(log => {
          try {
            const parsed = JSON.parse(log);
            return parsed.ipAddress || parsed.ip;
          } catch {
            return false;
          }
        });

        expect(ipLogs.length).toBeGreaterThan(0);
      } finally {
        console.log = originalLog;
      }
    });

    test('should include user agent in security logs', async () => {
      const user = await testClient.createTestUser();
      
      // Mock console to capture logs
      const logs: string[] = [];
      const originalLog = console.log;
      console.log = jest.fn((message) => logs.push(message));

      try {
        await testClient.post('/api/auth/login', {
          email: user.email,
          password: 'TestPassword123!',
        }, {
          headers: {
            'User-Agent': 'Test-Agent/1.0',
          },
        });

        // Look for logs with user agent
        const uaLogs = logs.filter(log => {
          try {
            const parsed = JSON.parse(log);
            return parsed.userAgent;
          } catch {
            return false;
          }
        });

        expect(uaLogs.length).toBeGreaterThan(0);
      } finally {
        console.log = originalLog;
      }
    });
  });
});