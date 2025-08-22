require('dotenv').config();

// Load models into the environment application
require('./models/mdlArticles');
require('./models/mdlCategories');
require('./models/mdlUsers');

// Load libraries
const createError = require('http-errors');
const express = require('express');
const bodyParser = require('body-parser');
const mongoose = require('mongoose');
const cors = require('cors');
const helmet = require("helmet");
const session = require('cookie-session');
const timeout = require('connect-timeout');
const rateLimit = require('express-rate-limit');
const slowDown = require('express-slow-down');
const Joi = require('joi');

// Import middleware and models
const { allowGuest, requirePermission, requireMinRoleLevel } = require('./middleware/auth');
const User = mongoose.model('Users');

// Creates application
const app = express();

// RATE LIMITING CONFIGURATION
const generalLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, 
    max: 200,
    message: {
        status_code: 429,
        status_message: 'Too Many Requests',
        data: { message: 'Too many requests from this IP, please try again later' }
    },
    standardHeaders: true,
    legacyHeaders: false,
    skip: (req) => {
        return req.path === '/health';
    }
});

// Rate limiter estricto para autenticación
const authLimiter = rateLimit({
    windowMs: 15 * 60 * 1000, 
    max: 5, 
    message: {
        status_code: 429,
        status_message: 'Too Many Requests',
        data: { message: 'Too many login attempts, please try again later' }
    },
    skipSuccessfulRequests: true,
    standardHeaders: true,
    legacyHeaders: false
});

// Rate limiter para APIs críticas (crear, actualizar, eliminar)
const strictLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 50, 
    message: {
        status_code: 429,
        status_message: 'Too Many Requests',
        data: { message: 'Too many write operations, please try again later' }
    },
    standardHeaders: true,
    legacyHeaders: false
});

// Slow down para requests sospechosos
const speedLimiter = slowDown({
    windowMs: 15 * 60 * 1000,
    delayAfter: 100, 
    delayMs: () => 500, 
    maxDelayMs: 20000, 
    validate: {
        delayMs: false 
    }
});

// VALIDATION SCHEMAS
const validationSchemas = {
    user: {
        register: Joi.object({
            name: Joi.string().min(2).max(50).required().trim()
                .pattern(/^[a-zA-ZÀ-ÿ\s]+$/, 'letters and spaces only'),
            email: Joi.string().email().required().lowercase().max(100),
            password: Joi.string().min(8).max(128).required()
                .pattern(/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]/, 
                'password requirements')
                .messages({
                    'string.pattern.name': 'Password must contain at least one uppercase letter, one lowercase letter, one number and one special character'
                }),
            role: Joi.string().valid('USER', 'MODERATOR', 'ADMIN').optional()
        }),
        update: Joi.object({
            name: Joi.string().min(2).max(50).trim()
                .pattern(/^[a-zA-ZÀ-ÿ\s]+$/, 'letters and spaces only').optional(),
            email: Joi.string().email().lowercase().max(100).optional(),
            role: Joi.string().valid('USER', 'MODERATOR', 'ADMIN').optional(),
            isActive: Joi.boolean().optional()
        }),
        login: Joi.object({
            email: Joi.string().email().required().lowercase().max(100),
            password: Joi.string().required().max(128)
        })
    },
    article: {
        create: Joi.object({
            title: Joi.string().min(5).max(200).required().trim(),
            content: Joi.string().min(10).max(50000).required().trim(),
            summary: Joi.string().max(500).optional().trim(),
            categoryId: Joi.string().pattern(/^[0-9a-fA-F]{24}$/, 'valid MongoDB ObjectId').optional(),
            tags: Joi.array().items(Joi.string().max(50).trim()).max(10).optional(),
            isPublished: Joi.boolean().optional()
        }),
        update: Joi.object({
            title: Joi.string().min(5).max(200).trim().optional(),
            content: Joi.string().min(10).max(50000).trim().optional(),
            summary: Joi.string().max(500).trim().optional(),
            categoryId: Joi.string().pattern(/^[0-9a-fA-F]{24}$/, 'valid MongoDB ObjectId').optional(),
            tags: Joi.array().items(Joi.string().max(50).trim()).max(10).optional(),
            isPublished: Joi.boolean().optional()
        })
    },
    category: {
        create: Joi.object({
            name: Joi.string().min(2).max(100).required().trim(),
            description: Joi.string().max(500).optional().trim(),
            color: Joi.string().pattern(/^#[0-9A-Fa-f]{6}$/, 'valid hex color').optional()
        }),
        update: Joi.object({
            name: Joi.string().min(2).max(100).trim().optional(),
            description: Joi.string().max(500).trim().optional(),
            color: Joi.string().pattern(/^#[0-9A-Fa-f]{6}$/, 'valid hex color').optional()
        })
    },
    comment: {
        create: Joi.object({
            content: Joi.string().min(1).max(1000).required().trim(),
            articleId: Joi.string().pattern(/^[0-9a-fA-F]{24}$/, 'valid MongoDB ObjectId').required()
        })
    }
};

// Validation middleware
const validate = (schema) => {
    return (req, res, next) => {
        const { error } = schema.validate(req.body);
        if (error) {
            return res.status(400).json({
                status_code: 400,
                status_message: 'Validation Error',
                data: { 
                    message: error.details[0].message,
                    field: error.details[0].path[0]
                }
            });
        }
        next();
    };
};

// SECURITY MIDDLEWARE SETUP
app.use(timeout('15s'));

// 2. RATE LIMITING - Aplicar antes que otros middlewares
app.use('/auth/login', authLimiter);
app.use('/auth/register', authLimiter);
app.use('/', speedLimiter);
app.use('/', generalLimiter);

// 3. HELMET - Enhanced Security headers
app.use(helmet({
    contentSecurityPolicy: {
        directives: {
            defaultSrc: ["'self'"],
            styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
            scriptSrc: ["'self'", "'nonce-" + generateNonce() + "'"],
            imgSrc: ["'self'", "data:", "blob:", "https:", "http:"],
            connectSrc: ["'self'"],
            fontSrc: ["'self'", "https://fonts.gstatic.com"],
            objectSrc: ["'none'"],
            mediaSrc: ["'self'"],
            frameSrc: ["'none'"],
            baseUri: ["'self'"],
            formAction: ["'self'"],
            upgradeInsecureRequests: process.env.NODE_ENV === 'production' ? [] : null
        },
    },
    crossOriginEmbedderPolicy: false,
    hsts: {
        maxAge: 31536000, 
        includeSubDomains: true,
        preload: true
    },
    noSniff: true,
    frameguard: { action: 'deny' },
    referrerPolicy: { policy: 'same-origin' }
}));

// Helper function 
function generateNonce() {
    return Math.random().toString(36).substring(2, 15);
}

// 4. CORS - Cross Origin Resource Sharing 
const allowedOrigins = (process.env.ALLOWED_ORIGINS || 'http://localhost:3000').split(',');
app.use(cors({
    origin: function (origin, callback) {
        if (!origin) return callback(null, true);
        if (allowedOrigins.indexOf(origin) !== -1) {
            callback(null, true);
        } else {
            callback(new Error('Not allowed by CORS'));
        }
    },
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Requested-With'],
    exposedHeaders: ['X-Total-Count', 'X-Page-Count']
}));

// 5. CORS HEADERS 
app.use((req, res, next) => {
    res.header('Access-Control-Allow-Credentials', 'true');
    res.header('Access-Control-Max-Age', '86400'); 
    next();
});

// 6. COOKIE SESSION
app.use(session({
    name: 'session',
    keys: [process.env.JWT_SECRET || 'your-super-secret-session-key'],
    maxAge: 24 * 60 * 60 * 1000, 
    secure: process.env.NODE_ENV === 'production',
    httpOnly: true,
    sameSite: 'strict'
}));

// BODY PARSER - Límites granulares por ruta
const defaultJsonParser = bodyParser.json({ type: 'application/json', limit: '1mb' });
const authJsonParser = bodyParser.json({ type: 'application/json', limit: '10kb' });
const articleJsonParser = bodyParser.json({ type: 'application/json', limit: '5mb' });
const uploadJsonParser = bodyParser.json({ type: 'application/json', limit: '10mb' });

app.use(bodyParser.urlencoded({ extended: true, limit: '1mb' }));

// 8. KEEP ALIVE - Configuración de conexión persistente
app.use((req, res, next) => {
    res.set('Connection', 'keep-alive');
    res.set('Keep-Alive', 'timeout=5, max=1000');
    next();
});

// MongoDB Connection
const mongoOptions = { dbName: process.env.MONGODB_DB || 'dbArticles', maxPoolSize: 10, serverSelectionTimeoutMS: 5000, socketTimeoutMS: 45000 };
mongoose.connect(process.env.MONGODB_URI || 'mongodb://localhost:27017', mongoOptions)
    .then(async () => { console.log('✅ Conectado a MongoDB exitosamente'); await createRootUser(); })
    .catch(err => console.error('Error de conexión a MongoDB:', err));

async function createRootUser() {
    try {
        const rootUser = await User.findOne({ role: 'ROOT' });
        if (!rootUser) {
            const newRootUser = new User({ name: 'Root Administrator', email: 'root@system.local', password: 'root123456', role: 'ROOT', isActive: true });
            await newRootUser.save();
            console.log('Usuario ROOT creado exitosamente');
        } else {
            console.log('  Usuario ROOT ya existe');
        }
    } catch (error) {
        console.error(' Error creando usuario ROOT:', error.message);
    }
}

// Load routes
const indexRouter = require('./routes/index');
const authorRouter = require('./routes/author');
const articleRouter = require('./routes/article');
const commentRouter = require('./routes/comment');
const categoryRouter = require('./routes/category');
const usersRouter = require('./routes/users');
const authRouter = require('./routes/auth');

// Routes configuration with security middleware
app.use('/', indexRouter);
app.use('/author', authorRouter);
app.use('/auth/login', authJsonParser, validate(validationSchemas.user.login));
app.use('/auth/register', authJsonParser, validate(validationSchemas.user.register));
app.use('/auth', authJsonParser, authRouter);

// Rutas protegidas con validación
app.use('/article', strictLimiter, articleJsonParser, validate(validationSchemas.article.create), allowGuest, articleRouter);
app.use('/comment', defaultJsonParser, validate(validationSchemas.comment.create), requireMinRoleLevel(1), commentRouter);
app.use('/category', defaultJsonParser, validate(validationSchemas.category.create), allowGuest, categoryRouter);
app.use('/users', strictLimiter, defaultJsonParser, validate(validationSchemas.user.update), usersRouter);

// Error handling
app.use((err, req, res, next) => {
    console.error('Error:', err.stack);
    res.status(500).json({ status_code: 500, status_message: 'Internal Server Error', data: { message: 'Something went wrong' } });
});

// HEALTH CHECK
app.get('/health', (req, res) => {
    res.status(200).json({ status_code: 200, status_message: 'Ok', data: { message: 'API is healthy', timestamp: new Date().toISOString(), uptime: process.uptime(), environment: process.env.NODE_ENV || 'development' } });
});

// SERVER START
const PORT = process.env.PORT || 5005;
const server = app.listen(PORT, () => {
    console.log(` SERVER RUNNING ON PORT ${PORT}`);
});

module.exports = app;
