import dotenv from 'dotenv';
dotenv.config();
import express from 'express'; 
import cors from 'cors';
import foodRouter from './routers/food.router.js';
import userRouter from './routers/user.router.js';
import {dbconnect} from './config/database.config.js';
import orderRouter from './routers/order.router.js';
dbconnect();
const app = express();
app.use(express.json());
const allowedOrigins = (process.env.CLIENT_ORIGIN || 'http://localhost:3000')
    .split(',')
    .map(origin => origin.trim())
    .filter(Boolean);

app.use(cors({
    credentials: true,
    origin: allowedOrigins,
}));
app.use('/api/foods',foodRouter);
app.use('/api/users',userRouter);
app.use('/api/orders',orderRouter);

app.get('/api/health', (req, res) => {
    res.json({ status: 'ok' });
});

if (!process.env.VERCEL) {
    const PORT = process.env.PORT || 8080;
    app.listen(PORT, () => {
        console.log('listening on port' + PORT);
    });
}

export default app;
