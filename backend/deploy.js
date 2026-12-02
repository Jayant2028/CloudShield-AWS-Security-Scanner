import express from 'express';
import {fileURLToPath} from 'node:url';

process.env.SCANNER_SECURE_COOKIE = '1';
process.env.SCANNER_ORIGINS = process.env.RENDER_EXTERNAL_URL;

const {createApp} = await import('./api/app.js');

const app = express();

app.use(express.json({limit:'16kb'}));

app.put('/api/credentials', (req,res)=>{
    res.status(403).json({
        error:'Real AWS credentials are disabled in the public demo.'
    });
});

app.post('/api/scans', (req,res,next)=>{
    if((req.body?.mode ?? 'demo') !== 'demo'){
        return res.status(403).json({
            error:'Only demo scanning is available.'
        });
    }
    next();
});

app.use(createApp());

app.use(express.static(
    fileURLToPath(new URL('../frontend/dist/',import.meta.url))
));

const PORT = process.env.PORT || 5000;

app.listen(PORT,'0.0.0.0',()=>{
    console.log(`Server running on port ${PORT}`);
});