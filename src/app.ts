import express from 'express';
import cookieParser from 'cookie-parser';
import authRouter from './routes/auth.route';
import userRouter from './routes/user.routes';
import adminRouter from './routes/admin.routes';


const app = express();

// middleware
app.use(express.json());
app.use(cookieParser());

app.get("/health", (_req, res) => {
    res.json({status: "ok"})
});

app.use('/api/v1/auth', authRouter);
app.use('/api/v1/user', userRouter);
app.use('/api/v1/admin', adminRouter);

export default app;