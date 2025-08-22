const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');
const User = mongoose.model('Users');

const JWT_SECRET = process.env.JWT_SECRET || 'your-super-secret-jwt-key-change-in-production';
const JWT_EXPIRE = process.env.JWT_EXPIRE || '24h';

// Generar token JWT
const generateToken = (user) => {
  const payload = {
    id: user._id,
    email: user.email,
    role: user.role,
    roleLevel: user.getRoleInfo().level
  };
  
  return jwt.sign(payload, JWT_SECRET, { 
    expiresIn: JWT_EXPIRE,
    issuer: 'mongoExpress-api',
    audience: 'mongoExpress-client'
  });
};

// Verificar token JWT
const verifyToken = (token) => {
  return jwt.verify(token, JWT_SECRET, {
    issuer: 'mongoExpress-api',
    audience: 'mongoExpress-client'
  });
};

// Middleware de autenticación
const authenticateToken = async (req, res, next) => {
  try {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1]; // Bearer TOKEN
    
    if (!token) {
      return res.status(401).json({
        status_code: 401,
        status_message: 'Unauthorized',
        data: { message: 'Access token required' }
      });
    }
    
    const decoded = verifyToken(token);
    const user = await User.findById(decoded.id).select('-password');
    
    if (!user || !user.isActive) {
      return res.status(401).json({
        status_code: 401,
        status_message: 'Unauthorized',
        data: { message: 'Invalid or inactive user' }
      });
    }
    
    req.user = user;
    next();
  } catch (error) {
    if (error.name === 'JsonWebTokenError') {
      return res.status(401).json({
        status_code: 401,
        status_message: 'Unauthorized',
        data: { message: 'Invalid token' }
      });
    }
    
    if (error.name === 'TokenExpiredError') {
      return res.status(401).json({
        status_code: 401,
        status_message: 'Unauthorized',
        data: { message: 'Token expired' }
      });
    }
    
    res.status(500).json({
      status_code: 500,
      status_message: 'Internal Server Error',
      data: { message: 'Authentication error' }
    });
  }
};

// Middleware para permitir invitados
const allowGuest = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];
  
  if (!token) {
    req.user = { 
      role: 'GUEST', 
      getRoleInfo: () => ({ level: 0, permissions: ['articles.read', 'categories.read'] }),
      hasPermission: (permission) => ['articles.read', 'categories.read'].includes(permission)
    };
    return next();
  }
  
  authenticateToken(req, res, next);
};

// Middleware para requerir rol específico
const requireRole = (role) => {
  return (req, res, next) => {
    if (!req.user || req.user.role !== role) {
      return res.status(403).json({
        status_code: 403,
        status_message: 'Forbidden',
        data: { message: `Access denied. ${role} role required` }
      });
    }
    next();
  };
};

// Middleware para requerir nivel mínimo de rol
const requireMinRoleLevel = (minLevel) => {
  return (req, res, next) => {
    if (!req.user || !req.user.hasMinRoleLevel || !req.user.hasMinRoleLevel(minLevel)) {
      return res.status(403).json({
        status_code: 403,
        status_message: 'Forbidden',
        data: { message: `Access denied. Minimum role level ${minLevel} required` }
      });
    }
    next();
  };
};

// Middleware para requerir permiso específico
const requirePermission = (permission) => {
  return (req, res, next) => {
    if (!req.user || !req.user.hasPermission || !req.user.hasPermission(permission)) {
      return res.status(403).json({
        status_code: 403,
        status_message: 'Forbidden',
        data: { message: `Access denied. Permission '${permission}' required` }
      });
    }
    next();
  };
};

// Middleware específico para ROOT
const requireRoot = requireRole('ROOT');

module.exports = {
  generateToken,
  verifyToken,
  authenticateToken,
  allowGuest,
  requireRole,
  requireMinRoleLevel,
  requirePermission,
  requireRoot
};