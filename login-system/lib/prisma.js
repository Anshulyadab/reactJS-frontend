import { PrismaClient } from "@prisma/client";

const globalForPrisma = globalThis;

// Use test client in test environment - simplified approach
const ClientClass = PrismaClient;

// Force a single instance across all modules
let prismaInstance;

if (globalForPrisma.prisma) {
  prismaInstance = globalForPrisma.prisma;
} else {
  prismaInstance = new ClientClass();
  globalForPrisma.prisma = prismaInstance;
}

export const prisma = prismaInstance;
export default prismaInstance;