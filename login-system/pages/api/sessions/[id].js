import { prisma } from "../../../lib/prisma.js";
import jwt from 'jsonwebtoken';

console.log('Session ID module loaded - timestamp:', new Date().toISOString());

async function handler(req, res) {
  console.log('=== SESSION ID HANDLER START ===');
  console.log('Session ID handler called! Timestamp:', new Date().toISOString());
  console.log('Session ID API called with method:', req.method, 'ID:', req.query.id);
  console.log('Handler function is executing!');
  
  try {
    if (req.method === 'DELETE') {
      console.log('About to call handleDeleteSession');
      return await handleDeleteSession(req, res);
    } else {
      console.log('Method not allowed:', req.method);
      return res.status(405).json({ error: 'Method not allowed' });
    }
  } catch (error) {
    console.error('Error in session ID API:', error);
    console.error('Error stack:', error.stack);
    return res.status(500).json({ error: 'Internal server error', details: error.message });
  }
}

export default handler;

async function verifyToken(req) {
  try {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return { success: false, error: 'Access token required' };
    }

    const token = authHeader.substring(7);
    const decoded = jwt.verify(token, process.env.ACCESS_SECRET);
    
    // Ensure userId is an integer
    const userId = parseInt(decoded.sub);

    // Check if session exists and is valid
    const session = await prisma.session.findFirst({
      where: {
        jti: decoded.jti,
        userId: userId
      }
    });

    if (!session) {
      return { success: false, error: 'Session invalid or revoked' };
    }

    return { success: true, decoded: { ...decoded, sub: userId }, session };
  } catch (error) {
    console.error('Token verification failed:', error);
    return { success: false, error: 'Invalid token' };
  }
}

async function handleDeleteSession(req, res) {
  try {
    console.log('=== DELETE SESSION HANDLER START ===');
    console.log('Handling delete session for ID:', req.query.id);
    console.log('Request method:', req.method);
    console.log('Request headers authorization:', req.headers.authorization);
    
    const authResult = await verifyToken(req);
    console.log('Auth result success:', authResult.success);
    console.log('Auth result error:', authResult.error);
    
    if (!authResult.success) {
      console.log('Auth failed:', authResult.error);
      return res.status(401).json({ error: authResult.error });
    }

    const userId = authResult.decoded.sub;
    const sessionId = parseInt(req.query.id);
    
    console.log('User ID:', userId, 'Session ID:', sessionId, 'Session ID type:', typeof sessionId);

    // Validate session ID is a valid number
    if (isNaN(sessionId)) {
      console.log('Invalid session ID - not a number');
      return res.status(400).json({ error: 'Invalid session ID' });
    }

    console.log('About to query for session...');
    // Check if session exists and belongs to the user
    const session = await prisma.session.findFirst({
      where: {
        id: sessionId,
        userId
      }
    });
    
    console.log('Found session:', session);

    if (!session) {
      console.log('Session not found for user', userId, 'and session ID', sessionId);
      return res.status(404).json({ error: "Session not found" });
    }

    console.log('About to delete session...');
    // Delete the session
    await prisma.session.delete({
      where: {
        id: sessionId
      }
    });
    
    console.log('Session deleted successfully');

    console.log('About to create audit log...');
    // Create audit log
    await prisma.auditLog.create({
      data: {
        userId,
        action: 'SESSION_REVOKED',
        metadata: JSON.stringify({ sessionId })
      }
    });

    console.log('Audit log created successfully');

    return res.status(200).json({ success: true });

  } catch (error) {
    console.error('=== SESSION REVOCATION ERROR ===');
    console.error('Error message:', error.message);
    console.error('Error name:', error.name);
    console.error('Error stack:', error.stack);
    console.error('Error code:', error.code);
    console.error('=== END ERROR ===');
    return res.status(500).json({ error: 'Internal server error', details: error.message });
  }
}