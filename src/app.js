import cookieParser from 'cookie-parser';
import express from 'express';
import cors from 'cors';

const app = express();

app.use(express.json({ limit: "16kb" }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(cookieParser({limit: "16kb" }));
app.use(cors({
  origin: process.env.CLIENT_URL || 'http://localhost:3000',
  credentials: true,
}));

//router import 
import userRoutes from './routes/user.routes.js';

//router use
app.use('/api/v1/users', userRoutes); 

export default app;