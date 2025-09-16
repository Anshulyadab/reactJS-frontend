# 🧪 Extended Test Suite - Test Plan

## Overview
This document tracks the comprehensive test coverage for the login system across 7 critical areas: Database Layer, Auth API, JWT Middleware, Role-Based Access, Security, Docker Environment, and Edge Cases.

## Test Status Legend
- ✅ **PASS** - Test implemented and passing
- ❌ **FAIL** - Test implemented but failing
- ⏳ **PENDING** - Test not yet implemented
- 🔄 **IN_PROGRESS** - Test currently being implemented

---

## 🔹 1. Database Layer Tests

| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| DB-001 | Insert valid user with unique username | User created successfully | ⏳ | |
| DB-002 | Insert duplicate username | Throws P2002 Prisma error | ⏳ | |
| DB-003 | Insert user with null/empty username | Validation error | ⏳ | |
| DB-004 | Password stored hashed (never plaintext) | Password is bcrypt hashed | ⏳ | |
| DB-005 | createdAt and updatedAt auto-populate | Timestamps set automatically | ⏳ | |

---

## 🔹 2. Auth API Tests

### Signup Tests
| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| AUTH-001 | Valid signup | 201 Created | ⏳ | |
| AUTH-002 | Signup with existing username | 400 Bad Request | ⏳ | |
| AUTH-003 | Signup with missing password | 400 Bad Request | ⏳ | |

### Login Tests
| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| AUTH-004 | Valid credentials | Returns accessToken & refreshToken | ⏳ | |
| AUTH-005 | Wrong password | 401 Unauthorized | ⏳ | |
| AUTH-006 | Non-existent username | 404 Not Found | ⏳ | |

### Refresh Tests
| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| AUTH-007 | Valid refresh token | Returns new access token | ⏳ | |
| AUTH-008 | Expired refresh token | 403 Forbidden | ⏳ | |
| AUTH-009 | Invalid refresh token | 403 Forbidden | ⏳ | |

### Logout Tests
| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| AUTH-010 | Logout with valid refresh token | Token removed from DB | ⏳ | |
| AUTH-011 | Logout with invalid token | 200 OK (idempotent) | ⏳ | |

---

## 🔹 3. JWT Middleware Tests

| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| JWT-001 | No token provided | 401 Unauthorized | ⏳ | |
| JWT-002 | Valid access token | 200 OK | ⏳ | |
| JWT-003 | Expired access token + valid refresh | Refresh flow works | ⏳ | |
| JWT-004 | Token signed with wrong secret | 403 Forbidden | ⏳ | |

---

## 🔹 4. Role-Based Access Tests

| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| RBAC-001 | Admin user with role=admin | 200 OK | ⏳ | |
| RBAC-002 | Normal user with role=user | 403 Forbidden | ⏳ | |
| RBAC-003 | Missing role field | Defaults to user | ⏳ | |
| RBAC-004 | Role change in DB | Access changes immediately | ⏳ | |

---

## 🔹 5. Security Tests

| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| SEC-001 | SQL Injection in username | Rejected safely | ⏳ | |
| SEC-002 | Brute force (5+ wrong logins) | Rate limit activated | ⏳ | |
| SEC-003 | Password length < 8 | Validation error | ⏳ | |
| SEC-004 | JWT token tampering | 403 Forbidden | ⏳ | |

---

## 🔹 6. Docker Environment Tests

| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| DOCKER-001 | docker-compose up | App available at :3000/api/health | ⏳ | |
| DOCKER-002 | Data persistence | Data survives down/up cycle | ⏳ | |
| DOCKER-003 | No DB connection errors | Clean logs | ⏳ | |

---

## 🔹 7. Edge Case Tests

| Test ID | Description | Expected Result | Status | Notes |
|---------|-------------|-----------------|--------|-------|
| EDGE-001 | Signup → immediate login | No race conditions | ⏳ | |
| EDGE-002 | Multiple refresh tokens per user | Only valid ones work | ⏳ | |
| EDGE-003 | Logout removes refresh token | Cannot reuse token | ⏳ | |
| EDGE-004 | Manual token deletion from DB | /refresh fails gracefully | ⏳ | |

---

## 📊 Test Coverage Summary

| Category | Total Tests | Implemented | Passing | Coverage % |
|----------|-------------|-------------|---------|------------|
| Database Layer | 5 | 0 | 0 | 0% |
| Auth API | 8 | 0 | 0 | 0% |
| JWT Middleware | 4 | 0 | 0 | 0% |
| Role-Based Access | 4 | 0 | 0 | 0% |
| Security | 4 | 0 | 0 | 0% |
| Docker Environment | 3 | 0 | 0 | 0% |
| Edge Cases | 4 | 0 | 0 | 0% |
| **TOTAL** | **32** | **0** | **0** | **0%** |

---

## 🎯 Implementation Priority

1. **Phase 1**: Database Layer + Auth API (Core functionality)
2. **Phase 2**: JWT Middleware + RBAC (Security foundation)
3. **Phase 3**: Security Tests + Edge Cases (Hardening)
4. **Phase 4**: Docker Environment (Deployment readiness)

---

## 📝 Notes

- All tests should use the SQLite test database
- Tests should be isolated and not depend on each other
- Use proper setup/teardown for database state
- Mock external dependencies where appropriate
- Ensure tests are deterministic and repeatable

---

*Last Updated: $(date)*
*Test Plan Version: 1.0*