import request from "supertest";
import signupHandler from "../pages/api/auth/signup.js";
import loginHandler from "../pages/api/auth/login.js";
import metricsHandler from "../pages/api/metrics.js";
import prisma from "../lib/prisma.js";

function handlerToExpress(fn) {
  const express = require("express");
  const bodyParser = require("body-parser");
  const app = express();
  app.use(bodyParser.json());
  app.use((req, res) => fn(req, res));
  return app;
}

describe("Metrics API", () => {
  let signupServer, loginServer, metricsServer;
  const user = { username: "leo", password: "Strong@1234" };

  beforeAll(async () => {
    signupServer = handlerToExpress(signupHandler);
    loginServer = handlerToExpress(loginHandler);
    metricsServer = handlerToExpress(metricsHandler);

    // Cleanup and create test user
    await prisma.user.deleteMany({ where: { username: user.username } });
    await request(signupServer).post("/").send(user);
  });

  afterAll(async () => {
    await prisma.$disconnect();
  });

  it("should expose Prometheus metrics in text format", async () => {
    const res = await request(metricsServer).get("/");
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toMatch(/text\/plain/);

    // Base metric
    expect(res.text).toMatch(/# HELP app_up/);
    expect(res.text).toMatch(/app_up 1/);
  });

  it("should increment login counters on success and failure", async () => {
    // Successful login
    await request(loginServer).post("/").send(user);

    // Failed login
    await request(loginServer)
      .post("/")
      .send({ username: user.username, password: "WrongPass" });

    const res = await request(metricsServer).get("/");

    expect(res.text).toMatch(/auth_logins_total [1-9][0-9]*/);
    expect(res.text).toMatch(/auth_failures_total [1-9][0-9]*/);
  });
});