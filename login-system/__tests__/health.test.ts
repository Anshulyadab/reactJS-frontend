import { createMocks } from 'node-mocks-http';
import { GET } from '../src/app/api/health/route';

describe('Health API', () => {
  it('should return ok', async () => {
    const response = await GET();
    const data = await response.json();

    expect(response.status).toBe(200);
    expect(data.status).toBe('ok');
  });
});
