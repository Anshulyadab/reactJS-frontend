import { createMocks } from 'node-mocks-http';
import { GET } from '../src/app/api/health/route';

describe('Health API', () => {
  it('should return ok', async () => {
    const { req, res } = createMocks({
      method: 'GET',
    });

    const response = await GET(req);
    const data = await response.json();

    expect(response.status).toBe(200);
    expect(data.status).toBe('ok');
  });
});