#!/usr/bin/env node

import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcrypt';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

// Initialize Prisma with the correct database URL
const prisma = new PrismaClient({
  datasources: {
    db: {
      url: process.env.DATABASE_URL || 'file:../prisma/dev.db'
    }
  }
});

const [,, cmd, arg1, arg2] = process.argv;

async function main() {
  try {
    if (cmd === 'promote') {
      if (!arg1) {
        console.error('Usage: node cli/admin.js promote <username>');
        process.exit(1);
      }

      const user = await prisma.user.findUnique({
        where: { username: arg1 }
      });

      if (!user) {
        console.error(`User '${arg1}' not found`);
        process.exit(1);
      }

      if (user.role === 'ADMIN') {
        console.log(`User '${arg1}' is already an admin`);
        process.exit(0);
      }

      await prisma.user.update({
        where: { username: arg1 },
        data: { role: 'ADMIN' }
      });

      // Log the action
      await prisma.auditLog.create({
        data: {
          userId: user.id,
          action: 'CLI_PROMOTE_USER',
          details: `User ${arg1} promoted to admin via CLI`,
          ipAddress: 'CLI',
          userAgent: 'CLI-Tool'
        }
      });

      console.log(`✅ ${arg1} promoted to admin`);

    } else if (cmd === 'reset-password') {
      if (!arg1 || !arg2) {
        console.error('Usage: node cli/admin.js reset-password <username> <newPassword>');
        process.exit(1);
      }

      const user = await prisma.user.findUnique({
        where: { username: arg1 }
      });

      if (!user) {
        console.error(`User '${arg1}' not found`);
        process.exit(1);
      }

      // Hash the new password
      const hash = await bcrypt.hash(arg2, 10);

      // Store old password in history before updating
      await prisma.passwordHistory.create({
        data: {
          userId: user.id,
          hash: user.password
        }
      });

      // Update password
      await prisma.user.update({
        where: { username: arg1 },
        data: { password: hash }
      });

      // Log the action
      await prisma.auditLog.create({
        data: {
          userId: user.id,
          action: 'CLI_RESET_PASSWORD',
          details: `Password reset for user ${arg1} via CLI`,
          ipAddress: 'CLI',
          userAgent: 'CLI-Tool'
        }
      });

      console.log(`✅ ${arg1}'s password has been reset`);

    } else if (cmd === 'revoke-sessions') {
      if (!arg1) {
        console.error('Usage: node cli/admin.js revoke-sessions <username>');
        process.exit(1);
      }

      const user = await prisma.user.findUnique({
        where: { username: arg1 }
      });

      if (!user) {
        console.error(`User '${arg1}' not found`);
        process.exit(1);
      }

      const result = await prisma.session.updateMany({
        where: { 
          userId: user.id,
          revoked: false
        },
        data: { 
          revoked: true,
          revokedAt: new Date()
        }
      });

      // Log the action
      await prisma.auditLog.create({
        data: {
          userId: user.id,
          action: 'CLI_REVOKE_SESSIONS',
          details: `${result.count} sessions revoked for user ${arg1} via CLI`,
          ipAddress: 'CLI',
          userAgent: 'CLI-Tool'
        }
      });

      console.log(`✅ All sessions revoked for ${arg1} (${result.count} sessions affected)`);

    } else if (cmd === 'list-users') {
      const users = await prisma.user.findMany({
        select: {
          id: true,
          username: true,
          email: true,
          role: true,
          createdAt: true,
          _count: {
            select: {
              sessions: true
            }
          }
        },
        orderBy: {
          createdAt: 'desc'
        }
      });

      console.log('\n📋 Users List:');
      console.log('─'.repeat(80));
      users.forEach(user => {
        console.log(`${user.username.padEnd(20)} | ${user.role.padEnd(8)} | ${user.email.padEnd(30)} | ${user._count.sessions} sessions`);
      });
      console.log('─'.repeat(80));
      console.log(`Total: ${users.length} users\n`);

    } else if (cmd === 'audit-log') {
      const limit = parseInt(arg1) || 10;
      const logs = await prisma.auditLog.findMany({
        include: {
          user: {
            select: {
              username: true
            }
          }
        },
        orderBy: {
          createdAt: 'desc'
        },
        take: limit
      });

      console.log(`\n📊 Recent Audit Log (last ${limit} entries):`);
      console.log('─'.repeat(100));
      logs.forEach(log => {
        const username = log.user?.username || 'System';
        const date = log.createdAt.toISOString().split('T')[0];
        const time = log.createdAt.toISOString().split('T')[1].split('.')[0];
        console.log(`${date} ${time} | ${username.padEnd(15)} | ${log.action.padEnd(25)} | ${log.details}`);
      });
      console.log('─'.repeat(100));
      console.log(`Total entries shown: ${logs.length}\n`);

    } else {
      console.log(`
🛠️  Admin CLI Tool

Usage:
  node cli/admin.js <command> [arguments]

Commands:
  promote <username>                    - Promote user to admin role
  reset-password <username> <password>  - Reset user password
  revoke-sessions <username>            - Revoke all sessions for user
  list-users                           - List all users
  audit-log [limit]                    - Show recent audit log entries (default: 10)

Examples:
  node cli/admin.js promote alice
  node cli/admin.js reset-password bob newpassword123
  node cli/admin.js revoke-sessions charlie
  node cli/admin.js list-users
  node cli/admin.js audit-log 20
      `);
    }
  } catch (error) {
    console.error('❌ Error:', error.message);
    process.exit(1);
  } finally {
    await prisma.$disconnect();
  }
}

main().then(() => process.exit(0)).catch((error) => {
  console.error('❌ Fatal error:', error);
  process.exit(1);
});