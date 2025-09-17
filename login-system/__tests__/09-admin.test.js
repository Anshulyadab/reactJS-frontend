import request from "supertest";
import signupHandler from "../pages/api/auth/signup.js";
import loginHandler from "../pages/api/auth/login.js";
import usersHandler from "../pages/api/admin/users.js";
import promoteHandler from "../pages/api/admin/[id]/promote.js";
import deleteHandler from "../pages/api/admin/[id]/index.js";
import prisma from "../lib/prisma.js";

function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();
  app.use(bodyParser.json());
  app.use("/", (req, res) => fn(req, res));
  return app;
}

describe("Admin APIs", () => {
  let signupServer, loginServer, usersServer, promoteServer, deleteServer;
  let userToken, adminToken, userId;

  beforeAll(async () => {
    signupServer = handlerToExpress(signupHandler);
    loginServer = handlerToExpress(loginHandler);
    usersServer = handlerToExpress(usersHandler);
    promoteServer = handlerToExpress(promoteHandler);
    deleteServer = handlerToExpress(deleteHandler);

    // Cleanup users
    await prisma.user.deleteMany({ where: { username: { in: ["ivy", "adminIvy"] } } });

    // Create normal user
    await request(signupServer)
      .post("/")
      .send({ username: "ivy", password: "Strong@1234" });

    const userLogin = await request(loginServer)
      .post("/")
      .send({ username: "ivy", password: "Strong@1234" });

    userToken = userLogin.body.access;
    const payload = JSON.parse(Buffer.from(userToken.split(".")[1], "base64").toString());
    userId = payload.sub;

    // Create admin user directly in DB
    const adminUser = await prisma.user.create({
      data: { username: "adminIvy", password: "hashed", role: "admin" },
    });

    // Generate token for admin user (manual login not needed)
    const jwt = require("jsonwebtoken");
    adminToken = jwt.sign(
      { sub: adminUser.id, role: "admin", jti: "admintest" },
      process.env.ACCESS_SECRET,
      { expiresIn: "15m" }
    );
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should forbid non-admin from listing users", async () => {
    const res = await request(usersServer)
      .get("/")
      .set("Authorization", `Bearer ${userToken}`);

    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: "Forbidden" });
  });

  it("should allow admin to list users", async () => {
    const res = await request(usersServer)
      .get("/")
      .set("Authorization", `Bearer ${adminToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty("users");
    expect(Array.isArray(res.body.users)).toBe(true);
    expect(res.body.users[0]).toHaveProperty("username");
  });

  it("should promote a user to admin", async () => {
    const res = await request(promoteServer)
      .put("/")
      .query({ id: userId })
      .set("Authorization", `Bearer ${adminToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      success: true,
      user: { id: userId, role: "admin" },
    });

    const updated = await prisma.user.findUnique({ where: { id: userId } });
    expect(updated.role).toBe("admin");

    const audit = await prisma.auditLog.findFirst({
      where: { action: "PROMOTE_USER" },
    });
    expect(audit).not.toBeNull();
  });

  it("should delete a user as admin", async () => {
    const res = await request(deleteServer)
      .delete("/")
      .query({ id: userId })
      .set("Authorization", `Bearer ${adminToken}`);

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ success: true });

    const deleted = await prisma.user.findUnique({ where: { id: userId } });
    expect(deleted).toBeNull();

    const audit = await prisma.auditLog.findFirst({
      where: { action: "DELETE_USER" },
    });
    expect(audit).not.toBeNull();
  });

  it("should forbid non-admin from deleting a user", async () => {
    // Recreate user
    const newUser = await prisma.user.create({
      data: { username: "ivy2", password: "hashed", role: "user" },
    });

    const res = await request(deleteServer)
      .delete("/")
      .query({ id: newUser.id })
      .set("Authorization", `Bearer ${userToken}`);

    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: "Forbidden" });
  });
});