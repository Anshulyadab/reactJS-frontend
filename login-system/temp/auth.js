"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.requireRole = exports.authenticate = void 0;
const jsonwebtoken_1 = __importDefault(require("jsonwebtoken"));
const prisma_1 = require("@/lib/prisma");
async function authenticate(req) {
    const authHeader = req.headers.get('authorization');
    if (!authHeader?.startsWith('Bearer ')) {
        return new Response(JSON.stringify({ error: 'Unauthorized' }), {
            status: 401,
            headers: { 'Content-Type': 'application/json' }
        });
    }
    const token = authHeader.split(' ')[1];
    try {
        const decoded = jsonwebtoken_1.default.verify(token, process.env.ACCESS_SECRET);
        const user = await prisma_1.prisma.user.findUnique({
            where: { id: decoded.id },
            select: { id: true, username: true, role: true }
        });
        if (!user) {
            return new Response(JSON.stringify({ error: 'User not found' }), {
                status: 401,
                headers: { 'Content-Type': 'application/json' }
            });
        }
        req.user = { ...user, email: '' }; // Add empty email since it's not in test schema
        return null;
    }
    catch (error) {
        return new Response(JSON.stringify({ error: 'Invalid token' }), {
            status: 401,
            headers: { 'Content-Type': 'application/json' }
        });
    }
}
exports.authenticate = authenticate;
function requireRole(role) {
    return async function (req) {
        // First authenticate the user
        const authError = await authenticate(req);
        if (authError)
            return authError;
        // Check if user has required role
        if (req.user?.role !== role) {
            return new Response(JSON.stringify({ error: 'Forbidden: Insufficient permissions' }), {
                status: 403,
                headers: { 'Content-Type': 'application/json' }
            });
        }
        return null;
    };
}
exports.requireRole = requireRole;
