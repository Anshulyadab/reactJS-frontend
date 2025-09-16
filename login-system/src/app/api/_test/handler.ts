import { NextRequest } from 'next/server';

type Handler = (req: NextRequest) => Promise<Response>;

export function createRequestHandler(handler: Handler) {
  return async function(req: any, res: any) {
    // Convert Express-style request to Next.js request
    const url = new URL(req.url || 'http://localhost');
    const headers = new Headers(req.headers);
    const nextReq = new NextRequest(url, {
      method: req.method,
      headers,
      body: req.method !== 'GET' && req.method !== 'HEAD' ? JSON.stringify(req.body) : null,
    });

    try {
      // Call the Next.js route handler
      const response = await handler(nextReq);
      
      // Convert Next.js response to Express-style response
      const body = response.headers.get('content-type')?.includes('application/json')
        ? await response.json()
        : await response.text();

      // Set status code
      res.status(response.status);

      // Set headers
      response.headers.forEach((value, key) => {
        res.setHeader(key, value);
      });

      // Send response
      res.send(body);
    } catch (error) {
      console.error('Error in request handler:', error);
      res.status(500).json({ error: 'Internal Server Error' });
    }
  };
}