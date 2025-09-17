import { describe, it, expect } from '@jest/globals';
import { GET } from '../src/app/api/health/route';

describe("Health Check API", () => {
  it("should return 200 with status ok", async () => {
    const response = await GET();
    const data = await response.json();
    
    expect(response.status).toBe(200);
    expect(data).toEqual({ status: "ok" });
  });

  it("should return JSON content type", async () => {
    const response = await GET();
    expect(response.headers.get('content-type')).toMatch(/application\/json/);
  });
});