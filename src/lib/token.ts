import jwt from "jsonwebtoken";

// create access token
export const createAccessToken = (
  userId: string,
  role: "user" | "admin",
  tokenVersion: number,
) => {
  const payload = { sub: userId, role, tokenVersion };

  return jwt.sign(payload, process.env.JWT_ACCESS_SECRET!, {
    expiresIn: "30m",
  });
};

// verify access token
export const verifyAccessToken = (token: string) => {
  return jwt.verify(token, process.env.JWT_ACCESS_SECRET!) as {
    sub: string;
    role: 'user' | 'admin';
    tokenVersion: number;
  };
};

// create refresh token
export const createRefreshToken = (userId: string, tokenVersion: number) => {
  const payload = { sub: userId, tokenVersion };

  return jwt.sign(payload, process.env.JWT_ACCESS_SECRET!, {
    expiresIn: "7d",
  });
};

// verify refresh token
export const verifyRefreshToken = (token: string) => {
  return jwt.verify(token, process.env.JWT_ACCESS_SECRET!) as {
    sub: string;
    tokenVersion: number;
  };
};
