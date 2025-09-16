/**
 * Performance & Load Tests
 * Tests system performance under load and concurrent operations
 */

import { createMocks } from 'node-mocks-http';
import { NextRequest } from 'next/server';
import { POST as signupHandler } from '../src/app/api/auth/signup/route';
import { POST as loginHandler } from '../src/app/api/auth/login/route';
import { POST as refreshHandler } from '../src/app/api/auth/refresh/route';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

describe('🔹 Category 13: Performance & Load Tests', () => {
  beforeAll(async () => {
    // Clean up test data
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterEach(async () => {
    // Clean up after each test
    await prisma.user.deleteMany({});
    await prisma.refreshToken.deleteMany({});
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('PERF-001: Concurrent Signups Performance', () => {
    it('should handle 100 signups in parallel with average response time < 2s', async () => {
      const startTime = Date.now();
      const signupPromises: Promise<{ duration: number; success: boolean; index: number }>[] = [];

      // Create 100 concurrent signup requests
      for (let i = 0; i < 100; i++) {
        const promise = (async (index: number) => {
          const requestStart = Date.now();
          
          const { req, res } = createMocks({
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: {
              username: `perfuser${index}`,
              email: `perfuser${index}@example.com`,
              password: 'ValidPass123!'
            }
          });

          await signupHandler(req as unknown as NextRequest);
          
          const duration = Date.now() - requestStart;
          const success = res._getStatusCode() === 201;
          
          return { duration, success, index };
        })(i);

        signupPromises.push(promise);
      }

      const results = await Promise.all(signupPromises);
      const totalTime = Date.now() - startTime;

      // Calculate metrics
      const successfulRequests = results.filter(r => r.success);
      const averageResponseTime = results.reduce((sum, r) => sum + r.duration, 0) / results.length;
      const maxResponseTime = Math.max(...results.map(r => r.duration));
      const minResponseTime = Math.min(...results.map(r => r.duration));

      // Performance assertions
      expect(successfulRequests.length).toBe(100);
      expect(averageResponseTime).toBeLessThan(2000); // < 2 seconds average
      expect(totalTime).toBeLessThan(10000); // Total time < 10 seconds
      expect(maxResponseTime).toBeLessThan(5000); // No single request > 5 seconds

      console.log(`Performance Metrics:
        - Total requests: ${results.length}
        - Successful: ${successfulRequests.length}
        - Average response time: ${averageResponseTime.toFixed(2)}ms
        - Min response time: ${minResponseTime}ms
        - Max response time: ${maxResponseTime}ms
        - Total execution time: ${totalTime}ms`);

      // Verify all users were created in database
      const userCount = await prisma.user.count();
      expect(userCount).toBe(100);
    }, 15000); // 15 second timeout
  });

  describe('PERF-002: Concurrent Logins Performance', () => {
    it('should handle 500 logins in parallel and issue tokens correctly', async () => {
      // First, create test users
      const userCreationPromises = [];
      for (let i = 0; i < 50; i++) {
        const { req } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: `loginuser${i}`,
            email: `loginuser${i}@example.com`,
            password: 'ValidPass123!'
          }
        });

        userCreationPromises.push(signupHandler(req as unknown as NextRequest));
      }

      await Promise.all(userCreationPromises);

      // Now perform 500 concurrent logins (10 logins per user)
      const startTime = Date.now();
      const loginPromises: Promise<{ duration: number; success: boolean; hasTokens: boolean }>[] = [];

      for (let i = 0; i < 500; i++) {
        const userIndex = i % 50; // Cycle through users
        
        const promise = (async () => {
          const requestStart = Date.now();
          
          const { req, res } = createMocks({
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: {
              username: `loginuser${userIndex}`,
              password: 'ValidPass123!'
            }
          });

          await loginHandler(req as unknown as NextRequest);
          
          const duration = Date.now() - requestStart;
          const success = res._getStatusCode() === 200;
          
          let hasTokens = false;
          if (success) {
            const data = JSON.parse(res._getData());
            hasTokens = !!(data.accessToken && data.refreshToken);
          }
          
          return { duration, success, hasTokens };
        })();

        loginPromises.push(promise);
      }

      const results = await Promise.all(loginPromises);
      const totalTime = Date.now() - startTime;

      // Calculate metrics
      const successfulLogins = results.filter(r => r.success);
      const loginsWithTokens = results.filter(r => r.hasTokens);
      const averageResponseTime = results.reduce((sum, r) => sum + r.duration, 0) / results.length;

      // Performance assertions
      expect(successfulLogins.length).toBe(500);
      expect(loginsWithTokens.length).toBe(500);
      expect(averageResponseTime).toBeLessThan(1000); // < 1 second average
      expect(totalTime).toBeLessThan(15000); // Total time < 15 seconds

      console.log(`Login Performance Metrics:
        - Total login attempts: ${results.length}
        - Successful logins: ${successfulLogins.length}
        - Logins with valid tokens: ${loginsWithTokens.length}
        - Average response time: ${averageResponseTime.toFixed(2)}ms
        - Total execution time: ${totalTime}ms`);

      // Verify refresh tokens were created
      const refreshTokenCount = await prisma.refreshToken.count();
      expect(refreshTokenCount).toBe(500);
    }, 20000); // 20 second timeout
  });

  describe('PERF-003: Refresh Token Endpoint Under Load', () => {
    it('should handle refresh token requests without race conditions', async () => {
      // Create test users and login to get refresh tokens
      const refreshTokens: string[] = [];
      
      for (let i = 0; i < 20; i++) {
        const { req: signupReq } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: `refreshuser${i}`,
            email: `refreshuser${i}@example.com`,
            password: 'ValidPass123!'
          }
        });

        await signupHandler(signupReq as unknown as NextRequest);

        const { req: loginReq, res: loginRes } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: `refreshuser${i}`,
            password: 'ValidPass123!'
          }
        });

        await loginHandler(loginReq as unknown as NextRequest);
        const loginData = JSON.parse(loginRes._getData());
        refreshTokens.push(loginData.refreshToken);
      }

      // Perform concurrent refresh operations
      const startTime = Date.now();
      const refreshPromises = refreshTokens.map(async (token, index) => {
        const requestStart = Date.now();
        
        const { req, res } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: { refreshToken: token }
        });

        await refreshHandler(req as unknown as NextRequest);
        
        const duration = Date.now() - requestStart;
        const success = res._getStatusCode() === 200;
        
        let hasNewTokens = false;
        if (success) {
          const data = JSON.parse(res._getData());
          hasNewTokens = !!(data.accessToken && data.refreshToken);
        }
        
        return { duration, success, hasNewTokens, index };
      });

      const results = await Promise.all(refreshPromises);
      const totalTime = Date.now() - startTime;

      // Calculate metrics
      const successfulRefreshes = results.filter(r => r.success);
      const averageResponseTime = results.reduce((sum, r) => sum + r.duration, 0) / results.length;

      // Performance assertions
      expect(successfulRefreshes.length).toBe(20);
      expect(averageResponseTime).toBeLessThan(500); // < 500ms average
      expect(totalTime).toBeLessThan(5000); // Total time < 5 seconds

      console.log(`Refresh Performance Metrics:
        - Total refresh attempts: ${results.length}
        - Successful refreshes: ${successfulRefreshes.length}
        - Average response time: ${averageResponseTime.toFixed(2)}ms
        - Total execution time: ${totalTime}ms`);

      // Verify no race conditions - each user should have exactly one refresh token
      const users = await prisma.user.findMany({
        include: { refreshTokens: true }
      });

      users.forEach(user => {
        expect(user.refreshTokens.length).toBe(1);
      });
    }, 10000); // 10 second timeout
  });

  describe('PERF-004: Database Connection Pool Management', () => {
    it('should not exceed database connection pool size under stress', async () => {
      // Monitor database connections during high load
      const connectionPromises: Promise<any>[] = [];

      // Create 100 concurrent database operations
      for (let i = 0; i < 100; i++) {
        const promise = (async (index: number) => {
          // Simulate various database operations
          const operations = [
            () => prisma.user.count(),
            () => prisma.refreshToken.count(),
            () => prisma.user.findMany({ take: 1 }),
            () => prisma.refreshToken.findMany({ take: 1 })
          ];

          const operation = operations[index % operations.length];
          const startTime = Date.now();
          
          try {
            await operation();
            return { success: true, duration: Date.now() - startTime, index };
          } catch (error: any) {
            return { success: false, duration: Date.now() - startTime, index, error: error.message };
          }
        })(i);

        connectionPromises.push(promise);
      }

      const results = await Promise.all(connectionPromises);

      // Analyze results
      const successfulOperations = results.filter(r => r.success);
      const failedOperations = results.filter(r => !r.success);
      const averageResponseTime = results.reduce((sum, r) => sum + r.duration, 0) / results.length;

      // Assertions
      expect(successfulOperations.length).toBe(100);
      expect(failedOperations.length).toBe(0);
      expect(averageResponseTime).toBeLessThan(100); // Database operations should be fast

      console.log(`Database Connection Test:
        - Total operations: ${results.length}
        - Successful: ${successfulOperations.length}
        - Failed: ${failedOperations.length}
        - Average response time: ${averageResponseTime.toFixed(2)}ms`);

      // Check for connection pool errors
      const connectionErrors = failedOperations.filter(op => 
        op.error && op.error.toLowerCase().includes('connection')
      );
      expect(connectionErrors.length).toBe(0);
    }, 15000); // 15 second timeout
  });

  describe('PERF-005: Memory Usage Under Load', () => {
    it('should maintain stable memory usage during high load operations', async () => {
      const initialMemory = process.memoryUsage();
      
      // Perform memory-intensive operations
      const operations: Promise<any>[] = [];
      
      for (let i = 0; i < 200; i++) {
        const operation = (async (index: number) => {
          // Create and immediately clean up data
          const { req, res } = createMocks({
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: {
              username: `memuser${index}`,
              email: `memuser${index}@example.com`,
              password: 'ValidPass123!'
            }
          });

          await signupHandler(req as unknown as NextRequest);
          
          // Simulate some processing
          const data = JSON.parse(res._getData());
          return data;
        })(i);

        operations.push(operation);
      }

      await Promise.all(operations);

      // Force garbage collection if available
      if (global.gc) {
        global.gc();
      }

      const finalMemory = process.memoryUsage();
      
      // Calculate memory increase
      const heapIncrease = finalMemory.heapUsed - initialMemory.heapUsed;
      const heapIncreasePercent = (heapIncrease / initialMemory.heapUsed) * 100;

      console.log(`Memory Usage Test:
        - Initial heap: ${(initialMemory.heapUsed / 1024 / 1024).toFixed(2)} MB
        - Final heap: ${(finalMemory.heapUsed / 1024 / 1024).toFixed(2)} MB
        - Increase: ${(heapIncrease / 1024 / 1024).toFixed(2)} MB (${heapIncreasePercent.toFixed(2)}%)
        - RSS: ${(finalMemory.rss / 1024 / 1024).toFixed(2)} MB`);

      // Memory should not increase dramatically (less than 50% increase)
      expect(heapIncreasePercent).toBeLessThan(50);
      
      // RSS should be reasonable (less than 200MB for this test)
      expect(finalMemory.rss).toBeLessThan(200 * 1024 * 1024);
    }, 30000); // 30 second timeout
  });

  describe('PERF-006: Response Time Percentiles', () => {
    it('should meet response time SLA percentiles (P95 < 1s, P99 < 2s)', async () => {
      // Create test users first
      const userCount = 50;
      for (let i = 0; i < userCount; i++) {
        const { req } = createMocks({
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: {
            username: `slauser${i}`,
            email: `slauser${i}@example.com`,
            password: 'ValidPass123!'
          }
        });

        await signupHandler(req as unknown as NextRequest);
      }

      // Perform 1000 login requests to gather response time data
      const responseTimes: number[] = [];
      const batchSize = 50;
      const totalRequests = 1000;

      for (let batch = 0; batch < totalRequests / batchSize; batch++) {
        const batchPromises = [];
        
        for (let i = 0; i < batchSize; i++) {
          const userIndex = (batch * batchSize + i) % userCount;
          
          const promise = (async () => {
            const startTime = Date.now();
            
            const { req, res } = createMocks({
              method: 'POST',
              headers: { 'content-type': 'application/json' },
              body: {
                username: `slauser${userIndex}`,
                password: 'ValidPass123!'
              }
            });

            await loginHandler(req as unknown as NextRequest);
            
            const duration = Date.now() - startTime;
            const success = res._getStatusCode() === 200;
            
            return { duration, success };
          })();

          batchPromises.push(promise);
        }

        const batchResults = await Promise.all(batchPromises);
        batchResults.forEach(result => {
          if (result.success) {
            responseTimes.push(result.duration);
          }
        });

        // Small delay between batches to avoid overwhelming the system
        await new Promise(resolve => setTimeout(resolve, 10));
      }

      // Calculate percentiles
      responseTimes.sort((a, b) => a - b);
      const p50 = responseTimes[Math.floor(responseTimes.length * 0.5)];
      const p95 = responseTimes[Math.floor(responseTimes.length * 0.95)];
      const p99 = responseTimes[Math.floor(responseTimes.length * 0.99)];
      const average = responseTimes.reduce((sum, time) => sum + time, 0) / responseTimes.length;

      console.log(`Response Time Percentiles:
        - Total successful requests: ${responseTimes.length}
        - Average: ${average.toFixed(2)}ms
        - P50 (median): ${p50}ms
        - P95: ${p95}ms
        - P99: ${p99}ms
        - Min: ${responseTimes[0]}ms
        - Max: ${responseTimes[responseTimes.length - 1]}ms`);

      // SLA assertions
      expect(p95).toBeLessThan(1000); // P95 < 1 second
      expect(p99).toBeLessThan(2000); // P99 < 2 seconds
      expect(average).toBeLessThan(500); // Average < 500ms
      expect(responseTimes.length).toBeGreaterThan(950); // At least 95% success rate
    }, 60000); // 60 second timeout
  });
});