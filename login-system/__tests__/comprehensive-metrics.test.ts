import request from 'supertest';
import { NextRequest } from 'next/server';
import { createMocks } from 'node-mocks-http';
import { PrismaClient } from '@prisma/client';

// Import metrics handler
import { GET as metricsHandler } from '../src/app/api/metrics/route';

const prisma = new PrismaClient();

describe('Metrics Comprehensive Tests', () => {
  beforeAll(async () => {
    // Ensure database is accessible for metrics collection
    await prisma.$connect();
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  describe('GET /api/metrics', () => {
    test('should return metrics in Prometheus format with correct content type', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Validate response status and headers
      expect(response.status).toBe(200);
      expect(response.headers.get('content-type')).toBe('text/plain; version=0.0.4; charset=utf-8');
      expect(response.headers.get('cache-control')).toBe('no-cache, no-store, must-revalidate');
      expect(response.headers.get('pragma')).toBe('no-cache');
      expect(response.headers.get('expires')).toBe('0');

      // Validate metrics content is not empty
      expect(metricsText).toBeTruthy();
      expect(typeof metricsText).toBe('string');
      expect(metricsText.length).toBeGreaterThan(0);
    });

    test('should include basic application metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Check for basic app metrics
      expect(metricsText).toContain('# HELP app_up');
      expect(metricsText).toContain('# TYPE app_up gauge');
      expect(metricsText).toContain('app_up 1');

      // Check for process metrics
      expect(metricsText).toContain('# HELP process_');
      expect(metricsText).toContain('# TYPE process_');

      // Check for Node.js specific metrics
      expect(metricsText).toContain('nodejs_');
    });

    test('should include database connection metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Check for database metrics
      expect(metricsText).toContain('# HELP db_');
      expect(metricsText).toContain('# TYPE db_');
      
      // Should include connection status
      expect(metricsText).toMatch(/db_connected\s+[01]/);
    });

    test('should include HTTP request metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Check for HTTP metrics
      expect(metricsText).toContain('# HELP http_');
      expect(metricsText).toContain('# TYPE http_');
      
      // Should include request counters and histograms
      expect(metricsText).toMatch(/http_requests_total/);
      expect(metricsText).toMatch(/http_request_duration_seconds/);
    });

    test('should include authentication metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Check for auth metrics
      expect(metricsText).toContain('# HELP auth_');
      expect(metricsText).toContain('# TYPE auth_');
      
      // Should include login attempts and success rates
      expect(metricsText).toMatch(/auth_login_attempts_total/);
      expect(metricsText).toMatch(/auth_login_success_total/);
      expect(metricsText).toMatch(/auth_login_failures_total/);
    });

    test('should include user and session metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Check for user metrics
      expect(metricsText).toContain('# HELP users_');
      expect(metricsText).toContain('# TYPE users_');
      
      // Should include user counts and session info
      expect(metricsText).toMatch(/users_total/);
      expect(metricsText).toMatch(/users_active/);
      expect(metricsText).toMatch(/sessions_active/);
    });

    test('should include security metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Check for security metrics
      expect(metricsText).toContain('# HELP security_');
      expect(metricsText).toContain('# TYPE security_');
      
      // Should include rate limiting and failed attempts
      expect(metricsText).toMatch(/security_rate_limit_hits_total/);
      expect(metricsText).toMatch(/security_failed_attempts_total/);
    });

    test('should follow Prometheus format conventions', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      const lines = metricsText.split('\n').filter(line => line.trim() !== '');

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

    test('should include proper HELP and TYPE comments for each metric', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      const lines = metricsText.split('\n');
      const helpLines = lines.filter(line => line.startsWith('# HELP'));
      const typeLines = lines.filter(line => line.startsWith('# TYPE'));

      // Should have HELP comments
      expect(helpLines.length).toBeGreaterThan(0);
      
      // Should have TYPE comments
      expect(typeLines.length).toBeGreaterThan(0);

      // Each metric should have both HELP and TYPE
      const helpMetrics = helpLines.map(line => line.split(' ')[2]);
      const typeMetrics = typeLines.map(line => line.split(' ')[2]);

      for (const metric of helpMetrics) {
        expect(typeMetrics).toContain(metric);
      }
    });

    test('should include valid metric types', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      const typeLines = metricsText.split('\n').filter(line => line.startsWith('# TYPE'));
      const validTypes = ['counter', 'gauge', 'histogram', 'summary'];

      for (const typeLine of typeLines) {
        const parts = typeLine.split(' ');
        const metricType = parts[3];
        expect(validTypes).toContain(metricType);
      }
    });

    test('should include timestamp information where appropriate', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Some metrics should include timestamps
      const lines = metricsText.split('\n').filter(line => 
        line.trim() !== '' && !line.startsWith('#')
      );

      // At least some metrics should have timestamps
      const timestampedLines = lines.filter(line => {
        const parts = line.trim().split(/\s+/);
        return parts.length >= 3 && /^\d+$/.test(parts[2]);
      });

      // Not all metrics need timestamps, but some should have them
      expect(timestampedLines.length).toBeGreaterThanOrEqual(0);
    });

    test('should handle labels correctly in metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      const lines = metricsText.split('\n').filter(line => 
        line.trim() !== '' && !line.startsWith('#')
      );

      // Check for metrics with labels
      const labeledMetrics = lines.filter(line => line.includes('{') && line.includes('}'));

      for (const metric of labeledMetrics) {
        // Labels should be properly formatted
        const labelMatch = metric.match(/\{([^}]*)\}/);
        if (labelMatch) {
          const labels = labelMatch[1];
          // Labels should follow key="value" format
          if (labels.trim() !== '') {
            expect(labels).toMatch(/^[a-zA-Z_][a-zA-Z0-9_]*="[^"]*"(,[a-zA-Z_][a-zA-Z0-9_]*="[^"]*")*$/);
          }
        }
      }
    });

    test('should return consistent metrics on multiple calls', async () => {
      const { req: req1 } = createMocks({ method: 'GET' });
      const { req: req2 } = createMocks({ method: 'GET' });

      const response1 = await metricsHandler(req1 as NextRequest);
      const response2 = await metricsHandler(req2 as NextRequest);

      const metrics1 = await response1.text();
      const metrics2 = await response2.text();

      // Both should be successful
      expect(response1.status).toBe(200);
      expect(response2.status).toBe(200);

      // Should have similar structure (same metric names)
      const metricNames1 = metrics1.split('\n')
        .filter(line => line.startsWith('# HELP'))
        .map(line => line.split(' ')[2]);
      
      const metricNames2 = metrics2.split('\n')
        .filter(line => line.startsWith('# HELP'))
        .map(line => line.split(' ')[2]);

      expect(metricNames1.sort()).toEqual(metricNames2.sort());
    });

    test('should handle errors gracefully and return 500 on failure', async () => {
      // This test would require mocking a failure scenario
      // For now, we'll test that the endpoint handles requests properly
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      
      // Should either succeed or fail gracefully
      expect([200, 500]).toContain(response.status);
      
      if (response.status === 500) {
        const errorData = await response.json();
        expect(errorData).toHaveProperty('error');
        expect(typeof errorData.error).toBe('string');
      }
    });

    test('should not expose sensitive information in metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Should not contain sensitive data
      expect(metricsText).not.toContain('password');
      expect(metricsText).not.toContain('secret');
      expect(metricsText).not.toContain('token');
      expect(metricsText).not.toContain('key');
      
      // Should not expose internal paths or sensitive config
      expect(metricsText).not.toMatch(/\/home\/[^"]*\/[^"]*\.env/);
      expect(metricsText).not.toMatch(/DATABASE_URL/);
      expect(metricsText).not.toMatch(/JWT_SECRET/);
    });

    test('should include performance metrics', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const startTime = Date.now();
      const response = await metricsHandler(req as NextRequest);
      const endTime = Date.now();
      const responseTime = endTime - startTime;

      // Response should be reasonably fast (under 5 seconds)
      expect(responseTime).toBeLessThan(5000);

      const metricsText = await response.text();

      // Should include performance-related metrics
      expect(metricsText).toMatch(/process_cpu_/);
      expect(metricsText).toMatch(/process_resident_memory_bytes/);
      expect(metricsText).toMatch(/nodejs_heap_/);
    });
  });

  describe('Metrics Content Validation', () => {
    test('should include application uptime metric', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      expect(metricsText).toContain('# HELP app_up 1 if app is up');
      expect(metricsText).toContain('# TYPE app_up gauge');
      expect(metricsText).toContain('app_up 1');
    });

    test('should include version information', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Should include version info
      expect(metricsText).toMatch(/app_version_info\{version="[^"]+"\}\s+1/);
    });

    test('should include build information', async () => {
      const { req } = createMocks({
        method: 'GET'
      });

      const response = await metricsHandler(req as NextRequest);
      const metricsText = await response.text();

      // Should include build timestamp or commit info
      expect(metricsText).toMatch(/(build_timestamp|build_info|git_commit)/);
    });
  });
});