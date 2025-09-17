export const bearer = (req) => {
  const h = req.headers.authorization || req.headers.Authorization;
  if (!h) return null;
  const [type, token] = h.split(" ");
  if (type !== "Bearer" || !token) return null;
  return token;
};

export const sendRefreshCookie = (res, token) => {
  // For Next.js API routes
  res.setHeader("Set-Cookie", [
    `refresh_token=${token}; HttpOnly; Secure=${process.env.NODE_ENV!=="development"}; SameSite=Strict; Path=/; Max-Age=2592000`
  ]);
};

export const clearRefreshCookie = (res) => {
  res.setHeader("Set-Cookie", `refresh_token=; HttpOnly; Secure=${process.env.NODE_ENV!=="development"}; SameSite=Strict; Path=/; Max-Age=0`);
};