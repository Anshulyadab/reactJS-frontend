import { describe, it, expect } from '@jest/globals';
import { GET } from '../src/app/api/health/route';

describe('🏥 Health Endpoint Tests', () => {
  describe('GET /api/health', () => {
    it('should return 200 status with correct JSON structure', async () => {
      const response = await GET();
      const data = await response.json();

      // Status code validation
      expect(response.status).toBe(200);
      
      // JSON structure validation
      expect(data).toEqual({
        status: "ok"
      });
      
      // Type validation
      expect(typeof data.status).toBe('string');
      expect(data.status).toBe('ok');
    });

    it('should have correct response headers', async () => {
      const response = await GET();
      
      // Check content type
      expect(response.headers.get('content-type')).toContain('application/json');
    });

    it('should be consistent across multiple calls', async () => {
      const response1 = await GET();
      const response2 = await GET();
      const response3 = await GET();
      
      const data1 = await response1.json();
      const data2 = await response2.json();
      const data3 = await response3.json();
      
      // All responses should be identical
      expect(data1).toEqual(data2);
      expect(data2).toEqual(data3);
      expect(data1.status).toBe('ok');
      expect(data2.status).toBe('ok');
      expect(data3.status).toBe('ok');
    });

    it('should not include any sensitive information', async () => {
      const response = await GET();
      const data = await response.json();
      
      // Ensure no sensitive data is exposed
      expect(data).not.toHaveProperty('version');
      expect(data).not.toHaveProperty('environment');
      expect(data).not.toHaveProperty('database');
      expect(data).not.toHaveProperty('config');
      expect(data).not.toHaveProperty('secrets');
      
      // Should only have the status field
      expect(Object.keys(data)).toEqual(['status']);
    });
  });
});