import { NextFunction, Request, Response } from "express";

const requireRole = async (req: Request, res: Response, next: NextFunction) => {
  const authReq = req as any;
  const authUser = authReq.user;

  if (!authUser) {
    res.status(401).json({ message: "You are not auth user!" });
  }

  if (authUser.role !== "admin") {
    res
      .status(403)
      .json({ message: "You dont have correct role to access this route!" });
  }

  next();
};

export default requireRole;
