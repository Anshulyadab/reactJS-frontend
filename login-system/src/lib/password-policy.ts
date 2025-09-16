import bcrypt from 'bcrypt';
import { prisma } from '@/lib/prisma';

export interface PasswordPolicy {
  minLength: number;
  requireUppercase: boolean;
  requireLowercase: boolean;
  requireNumbers: boolean;
  requireSymbols: boolean;
  historyCount: number; // Number of previous passwords to check
}

export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  minLength: 8,
  requireUppercase: true,
  requireLowercase: true,
  requireNumbers: true,
  requireSymbols: true,
  historyCount: 5
};

export interface PasswordValidationResult {
  isValid: boolean;
  errors: string[];
}

export function validatePasswordComplexity(
  password: string,
  policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY
): PasswordValidationResult {
  const errors: string[] = [];

  // Check minimum length
  if (password.length < policy.minLength) {
    errors.push(`Password must be at least ${policy.minLength} characters long`);
  }

  // Check uppercase requirement
  if (policy.requireUppercase && !/[A-Z]/.test(password)) {
    errors.push('Password must contain at least one uppercase letter');
  }

  // Check lowercase requirement
  if (policy.requireLowercase && !/[a-z]/.test(password)) {
    errors.push('Password must contain at least one lowercase letter');
  }

  // Check numbers requirement
  if (policy.requireNumbers && !/\d/.test(password)) {
    errors.push('Password must contain at least one number');
  }

  // Check symbols requirement
  if (policy.requireSymbols && !/[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password)) {
    errors.push('Password must contain at least one special character');
  }

  return {
    isValid: errors.length === 0,
    errors
  };
}

export async function checkPasswordHistory(
  userId: string,
  newPassword: string,
  policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY
): Promise<boolean> {
  try {
    // Get recent password history
    const passwordHistory = await prisma.passwordHistory.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      take: policy.historyCount,
      select: { hash: true }
    });

    // Also check current password
    const currentUser = await prisma.user.findUnique({
      where: { id: userId },
      select: { password: true }
    });

    if (currentUser) {
      passwordHistory.unshift({ hash: currentUser.password });
    }

    // Check if new password matches any in history
    for (const entry of passwordHistory) {
      const isMatch = await bcrypt.compare(newPassword, entry.hash);
      if (isMatch) {
        return false; // Password was used before
      }
    }

    return true; // Password is not in history
  } catch (error) {
    console.error('Error checking password history:', error);
    // In case of error, allow the password change to prevent lockout
    return true;
  }
}

export async function addPasswordToHistory(
  userId: string,
  passwordHash: string
): Promise<void> {
  try {
    // Add new password to history
    await prisma.passwordHistory.create({
      data: {
        userId,
        hash: passwordHash
      }
    });

    // Clean up old history entries (keep only the most recent ones)
    const policy = DEFAULT_PASSWORD_POLICY;
    const oldEntries = await prisma.passwordHistory.findMany({
      where: { userId },
      orderBy: { createdAt: 'desc' },
      skip: policy.historyCount,
      select: { id: true }
    });

    if (oldEntries.length > 0) {
      await prisma.passwordHistory.deleteMany({
        where: {
          id: {
            in: oldEntries.map(entry => entry.id)
          }
        }
      });
    }
  } catch (error) {
    console.error('Error adding password to history:', error);
    // Don't throw error to prevent blocking password changes
  }
}

export async function validatePasswordChange(
  userId: string,
  newPassword: string,
  policy: PasswordPolicy = DEFAULT_PASSWORD_POLICY
): Promise<PasswordValidationResult> {
  // First check complexity
  const complexityResult = validatePasswordComplexity(newPassword, policy);
  if (!complexityResult.isValid) {
    return complexityResult;
  }

  // Then check history
  const isNotInHistory = await checkPasswordHistory(userId, newPassword, policy);
  if (!isNotInHistory) {
    return {
      isValid: false,
      errors: ['Password has been used recently. Please choose a different password.']
    };
  }

  return {
    isValid: true,
    errors: []
  };
}